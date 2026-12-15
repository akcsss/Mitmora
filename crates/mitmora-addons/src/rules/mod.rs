//! Rewrite rules: map local, map remote, header and body modification, block list,
//! anticache, anticomp and sticky cookies (FR-RULE-001~006).
//!
//! Each rule kind is configured with the mitmproxy option of the same name and syntax
//! ([`RuleOptions`]) and they all run in one addon, [`Rules`], in mitmproxy's addon order:
//!
//! | hook | rules |
//! | --- | --- |
//! | `request_headers` | `modify_headers` (request) |
//! | `request` | `block_list`, `anticache`, `anticomp`, `map_remote`, `map_local`, `modify_body`, `stickycookie` |
//! | `response_headers` | `modify_headers` (response) |
//! | `response` | `modify_body`, `stickycookie` |
//!
//! Request rules skip flows that already have a response (an earlier rule answered) or an
//! error; response rules skip failed flows.
//!
//! Paths in rules (`map_local`, `@file` replacements) are used as given: `~` is not expanded.
//!
//! Rules can also be given as values ([`Rule`], [`Rules::add_rule`]), as rule packs provide
//! them; they run after the option rules of the same kind.

mod block_list;
mod map_local;
mod map_remote;
mod modify_body;
mod modify_headers;
mod spec;
mod sticky_cookie;

use std::borrow::Cow;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use mitmora_filter::{ContentDecoder, Filter};
use mitmora_model::HttpFlow;
use mitmora_proxy::Addon;

use self::block_list::Block;
use self::map_local::MapLocal;
use self::map_remote::MapRemote;
use self::modify_body::ModifyBody;
use self::modify_headers::{ModifyHeaders, Side};
pub use self::spec::Replacement;
use self::sticky_cookie::StickyCookie;

/// The `Server` header of responses the rules make up.
const SERVER: &str = concat!("Mitmora ", env!("CARGO_PKG_VERSION"));

/// The largest body that rule filters decode to search it (`~b`, `~bq`, `~bs`).
const MATCH_DECODE_LIMIT: usize = 16 << 20;

/// An invalid rule option.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// No rule option has this name.
    #[error("unknown option: {0}")]
    UnknownOption(String),
    /// The option's value is not valid.
    #[error("cannot parse {option} option {value:?}: {reason}")]
    InvalidOption {
        /// The option name.
        option: String,
        /// The offending value.
        value: String,
        /// What is wrong with it.
        reason: String,
    },
    /// A rule given as a value is not valid.
    #[error("invalid rule {name}: {reason}")]
    InvalidRule {
        /// The rule's name, such as `com.mitmora.mocks/user`.
        name: String,
        /// What is wrong with it.
        reason: String,
    },
}

/// A rule given as a value rather than an option string. Its texts are used as written:
/// there are no backslash escapes.
#[derive(Debug, Clone)]
pub struct Rule {
    /// Names the rule in errors, such as `com.mitmora.mocks/user`.
    pub name: String,
    /// Selects the flows; `None` selects every flow.
    pub filter: Option<Filter>,
    /// What the rule does.
    pub kind: RuleKind,
}

/// What a [`Rule`] does; the same as the option of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleKind {
    /// Answer requests whose URL matches `url` from a file, or a directory it is looked up in.
    MapLocal {
        /// Regular expression searched in the URL.
        url: String,
        /// The file or directory.
        path: PathBuf,
    },
    /// Replace `url` (a regular expression) in the URL with a Python-style template.
    MapRemote {
        /// Regular expression replaced in the URL.
        url: String,
        /// The replacement template (`\1`, `\g<name>`).
        replacement: String,
    },
    /// Replace the header with `value`; `None` removes it.
    ModifyHeaders {
        /// The header name.
        name: String,
        /// The new value.
        value: Option<Replacement>,
    },
    /// Replace every match of `pattern` (`.` matches newlines) in bodies.
    ModifyBody {
        /// The regular expression.
        pattern: String,
        /// Inserted as written.
        replacement: Replacement,
    },
    /// Answer with an empty response of `status`; 444 closes the connection.
    Block {
        /// The status code.
        status: u16,
    },
}

/// The rule options, named and written like mitmproxy's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleOptions {
    /// `[/flow-filter]/url-regex/file-or-directory`: answer from local files.
    pub map_local: Vec<String>,
    /// `[/flow-filter]/url-regex/replacement`: send requests to another URL.
    pub map_remote: Vec<String>,
    /// `[/flow-filter]/name/[@]value`: replace (or, with an empty value, remove) headers.
    pub modify_headers: Vec<String>,
    /// `[/flow-filter]/regex/[@]replacement`: replace parts of bodies.
    pub modify_body: Vec<String>,
    /// `/flow-filter/status`: answer with an empty response; 444 closes the connection.
    pub block_list: Vec<String>,
    /// Remove request headers that let the server answer 304 Not Modified.
    pub anticache: bool,
    /// Ask servers for uncompressed responses.
    pub anticomp: bool,
    /// A flow filter selecting the requests that get the cookies servers set.
    pub stickycookie: Option<String>,
}

impl RuleOptions {
    /// The option names, for routing `--set name=value`.
    pub const NAMES: [&'static str; 8] = [
        "map_local",
        "map_remote",
        "modify_headers",
        "modify_body",
        "block_list",
        "anticache",
        "anticomp",
        "stickycookie",
    ];

    /// Returns `true` if setting `name` to `values` would reference any local filesystem path
    /// (parsed with the real rule separator syntax, before touching disk).
    pub fn references_local_file(name: &str, values: &[&str]) -> Result<bool, Error> {
        match name {
            "map_local" => Ok(!values.is_empty()),
            "modify_headers" | "modify_body" => {
                for &value in values {
                    let parsed =
                        spec::parse_spec(value).map_err(|reason| invalid(name, value, reason))?;
                    let replacement = Replacement::parse(parsed.replacement)
                        .map_err(|reason| invalid(name, value, reason))?;
                    if matches!(replacement, Replacement::File(_)) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// Sets an option from its textual form; list options take every value, the others
    /// exactly one. Values are checked by [`Rules::new`].
    pub fn set(&mut self, name: &str, values: &[&str]) -> Result<(), Error> {
        let list = || values.iter().map(|&value| value.to_owned()).collect();
        match name {
            "map_local" => self.map_local = list(),
            "map_remote" => self.map_remote = list(),
            "modify_headers" => self.modify_headers = list(),
            "modify_body" => self.modify_body = list(),
            "block_list" => self.block_list = list(),
            "anticache" | "anticomp" | "stickycookie" => {
                let [value] = values else {
                    return Err(invalid(name, &values.join(" "), "expected one value"));
                };
                match name {
                    "anticache" => self.anticache = parse_bool(name, value)?,
                    "anticomp" => self.anticomp = parse_bool(name, value)?,
                    _ => self.stickycookie = Some((*value).to_owned()).filter(|v| !v.is_empty()),
                }
            }
            _ => return Err(Error::UnknownOption(name.to_owned())),
        }
        Ok(())
    }
}

fn parse_bool(name: &str, value: &str) -> Result<bool, Error> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(invalid(name, value, "not a boolean")),
    }
}

fn invalid(option: &str, value: &str, reason: impl Into<String>) -> Error {
    Error::InvalidOption {
        option: option.to_owned(),
        value: value.to_owned(),
        reason: reason.into(),
    }
}

/// The addon applying every configured rule.
#[derive(Debug, Default)]
pub struct Rules {
    block_list: Vec<Guarded<Block>>,
    anticache: bool,
    anticomp: bool,
    map_remote: Vec<Guarded<MapRemote>>,
    map_local: Vec<Guarded<MapLocal>>,
    modify_body: Vec<Guarded<ModifyBody>>,
    modify_headers: Vec<Guarded<ModifyHeaders>>,
    sticky_cookie: Option<StickyCookie>,
}

type RuleGate = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

pub(crate) struct Guarded<T> {
    rule: T,
    gate: Option<RuleGate>,
}

impl<T: std::fmt::Debug> std::fmt::Debug for Guarded<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.rule.fmt(f)
    }
}

impl<T> Guarded<T> {
    pub(crate) fn is_active(&self) -> bool {
        self.gate.as_ref().is_none_or(|gate| gate())
    }

    pub(crate) fn active(&self) -> Option<&T> {
        self.is_active().then_some(&self.rule)
    }
}

impl Rules {
    /// Parses the rules; fails on the first invalid one. `map_local` paths and `@file`
    /// replacements must exist.
    pub fn new(options: &RuleOptions) -> Result<Self, Error> {
        Self::from_options(options)
    }

    /// Adds a rule after the rules of its kind; an invalid rule changes nothing.
    pub fn add_rule(&mut self, rule: Rule) -> Result<(), Error> {
        self.add_rule_with_gate(rule, None)
    }

    /// Adds a rule whose provider must remain active for it to run.
    pub fn add_conditional_rule(
        &mut self,
        rule: Rule,
        active: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<(), Error> {
        self.add_rule_with_gate(rule, Some(std::sync::Arc::new(active)))
    }

    fn add_rule_with_gate(&mut self, rule: Rule, gate: Option<RuleGate>) -> Result<(), Error> {
        self.add(rule.filter, rule.kind, gate)
            .map_err(|reason| Error::InvalidRule {
                name: rule.name,
                reason,
            })
    }

    fn add(
        &mut self,
        filter: Option<Filter>,
        kind: RuleKind,
        gate: Option<RuleGate>,
    ) -> Result<(), String> {
        match kind {
            RuleKind::MapLocal { url, path } => {
                self.map_local.push(Guarded {
                    rule: MapLocal::new(filter, &url, &path)?,
                    gate,
                });
            }
            RuleKind::MapRemote { url, replacement } => {
                self.map_remote.push(Guarded {
                    rule: MapRemote::new(filter, &url, &replacement)?,
                    gate,
                });
            }
            RuleKind::ModifyHeaders { name, value } => {
                let value = value.unwrap_or(Replacement::Literal(bytes::Bytes::new()));
                self.modify_headers.push(Guarded {
                    rule: ModifyHeaders::new(filter, name, value)?,
                    gate,
                });
            }
            RuleKind::ModifyBody {
                pattern,
                replacement,
            } => {
                self.modify_body.push(Guarded {
                    rule: ModifyBody::new(filter, &pattern, replacement)?,
                    gate,
                });
            }
            RuleKind::Block { status } => self.block_list.push(Guarded {
                rule: Block::new(filter, status)?,
                gate,
            }),
        }
        Ok(())
    }

    fn from_options(options: &RuleOptions) -> Result<Self, Error> {
        let sticky_cookie = match &options.stickycookie {
            Some(filter) => Some(StickyCookie::new(
                spec::parse_filter(filter)
                    .map_err(|reason| invalid("stickycookie", filter, reason))?,
            )),
            None => None,
        };
        Ok(Self {
            block_list: parse_all("block_list", &options.block_list, Block::parse)?,
            anticache: options.anticache,
            anticomp: options.anticomp,
            map_remote: parse_all("map_remote", &options.map_remote, MapRemote::parse)?,
            map_local: parse_all("map_local", &options.map_local, MapLocal::parse)?,
            modify_body: parse_all("modify_body", &options.modify_body, ModifyBody::parse)?,
            modify_headers: parse_all(
                "modify_headers",
                &options.modify_headers,
                ModifyHeaders::parse,
            )?,
            sticky_cookie,
        })
    }

    /// Whether no rule is configured, so the addon would do nothing.
    pub fn is_empty(&self) -> bool {
        self.block_list.is_empty()
            && !self.anticache
            && !self.anticomp
            && self.map_remote.is_empty()
            && self.map_local.is_empty()
            && self.modify_body.is_empty()
            && self.modify_headers.is_empty()
            && self.sticky_cookie.is_none()
    }
}

fn parse_all<T>(
    option: &str,
    values: &[String],
    parse: impl Fn(&str) -> Result<T, String>,
) -> Result<Vec<Guarded<T>>, Error> {
    values
        .iter()
        .map(|value| {
            parse(value)
                .map(|rule| Guarded { rule, gate: None })
                .map_err(|reason| invalid(option, value, reason))
        })
        .collect()
}

/// Whether a request rule may still change the flow.
fn request_pending(flow: &HttpFlow) -> bool {
    flow.response.is_none() && flow.error.is_none() && flow.live
}

#[async_trait]
impl Addon for Rules {
    fn name(&self) -> &str {
        "rules"
    }

    async fn request_headers(&self, flow: &mut HttpFlow) {
        if request_pending(flow) {
            modify_headers::apply(&self.modify_headers, flow, Side::Request).await;
        }
        // Header-only rules run before any body is streamed upstream so large streaming
        // requests are still blocked, mapped or rewritten before touching the origin server.
        if request_pending(flow) {
            block_list::apply(&self.block_list, flow, false);
        }
        if self.anticache {
            flow.request.headers.remove("if-modified-since");
            flow.request.headers.remove("if-none-match");
        }
        if self.anticomp {
            flow.request.headers.set("accept-encoding", "identity");
        }
        if request_pending(flow) {
            map_remote::apply(&self.map_remote, flow, false);
        }
        if request_pending(flow) {
            map_local::apply(&self.map_local, flow, false).await;
        }
        if request_pending(flow)
            && let Some(sticky_cookie) = &self.sticky_cookie
            && !sticky_cookie.inspects_body()
        {
            sticky_cookie.request(flow, now());
        }
    }

    async fn request(&self, flow: &mut HttpFlow) {
        if request_pending(flow) {
            block_list::apply(&self.block_list, flow, true);
        }
        if request_pending(flow) {
            map_remote::apply(&self.map_remote, flow, true);
        }
        if request_pending(flow) {
            map_local::apply(&self.map_local, flow, true).await;
        }
        if request_pending(flow) {
            modify_body::apply(&self.modify_body, flow).await;
        }
        if request_pending(flow)
            && let Some(sticky_cookie) = &self.sticky_cookie
            && sticky_cookie.inspects_body()
        {
            sticky_cookie.request(flow, now());
        }
    }

    async fn response_headers(&self, flow: &mut HttpFlow) {
        if flow.error.is_none() {
            modify_headers::apply(&self.modify_headers, flow, Side::Response).await;
        }
    }

    async fn response(&self, flow: &mut HttpFlow) {
        if flow.error.is_none() {
            modify_body::apply(&self.modify_body, flow).await;
        }
        if let Some(sticky_cookie) = &self.sticky_cookie {
            sticky_cookie.response(flow, now());
        }
    }
}

/// Whether a rule's filter (none matches everything) selects the flow.
fn matches(filter: Option<&Filter>, flow: &HttpFlow) -> bool {
    filter.is_none_or(|filter| filter.matches_with(flow, &EncodingDecoder))
}

/// Decodes bodies for filters with the engine's codecs, up to [`MATCH_DECODE_LIMIT`].
struct EncodingDecoder;

impl ContentDecoder for EncodingDecoder {
    fn decode<'a>(&self, content_encoding: &str, body: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        mitmora_proto::encoding::decode(body, content_encoding, MATCH_DECODE_LIMIT)
            .ok()
            .map(Cow::Owned)
    }
}

/// The current time in seconds since the Unix epoch.
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or_default()
}
