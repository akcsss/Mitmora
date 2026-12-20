//! Rewrite rules: map local, map remote, header and body modification, block list,
//! anticache, anticomp and sticky cookies (FR-RULE-001~006).
//!
//! Each rule kind is configured with the mitmproxy option of the same name and syntax
//! ([`RuleOptions`]) and they all run in one addon, [`Rules`], in mitmproxy's addon order:
//!
//! | hook | rules |
//! | --- | --- |
//! | `http_connect` | `network` (tunnel rules) |
//! | `request_headers` | `network`, `field` (request headers), `modify_headers` (request), `block_list` (header filter), `anticache`, `anticomp`, `map_remote` / `map_local` / `stickycookie` (header filter) |
//! | `request` | `field` (request body/condition), `block_list` (body filter), `map_remote` / `map_local` (body filter), `modify_body` (request), `stickycookie` (body filter) |
//! | `response_headers` | `modify_headers` (response), `field` (response headers) |
//! | `response` | `modify_body` (response), `field` (response body/condition), `stickycookie` (response) |
//!
//! Request rules skip flows that already have a response (an earlier rule answered) or an
//! error; response rules skip failed flows.
//!
//! Paths in rules (`map_local`, `@file` replacements) are used as given: `~` is not expanded.
//!
//! Rules can also be given as values ([`Rule`], [`Rules::add_rule`]), as rule packs provide
//! them; they run after the option rules of the same kind.

mod block_list;
mod definition;
mod field;
mod groups;
mod map_local;
mod map_remote;
mod modify_body;
mod modify_headers;
mod network;
mod spec;
mod sticky_cookie;

use std::borrow::Cow;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use mitmora_filter::{ContentDecoder, Filter};
use mitmora_model::{HttpFlow, RuleOutcome, RuleStage};
use mitmora_proxy::Addon;

use self::block_list::Block;
pub use self::definition::RuleDefinition;
use self::definition::{Guarded, RuleGate, RuleMeta, request_stage};
pub use self::field::{FieldKind, FieldRule, JsonCondition, MessageSide};
pub use self::groups::{GroupAction, NamedRule, RuleGroup};
use self::map_local::MapLocal;
use self::map_remote::MapRemote;
use self::modify_body::ModifyBody;
use self::modify_headers::{ModifyHeaders, Side};
pub use self::network::{NetworkAction, NetworkRule};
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
    /// Desktop groups. Scalar CLI and MCP updates leave them alone.
    pub groups: Vec<RuleGroup>,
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

/// Canonical catalog of built-in mitmproxy-compatible rule options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StandardOption {
    MapLocal,
    MapRemote,
    ModifyHeaders,
    ModifyBody,
    BlockList,
    Anticache,
    Anticomp,
    StickyCookie,
}

impl StandardOption {
    const ALL: [Self; 8] = [
        Self::MapLocal,
        Self::MapRemote,
        Self::ModifyHeaders,
        Self::ModifyBody,
        Self::BlockList,
        Self::Anticache,
        Self::Anticomp,
        Self::StickyCookie,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::MapLocal => "map_local",
            Self::MapRemote => "map_remote",
            Self::ModifyHeaders => "modify_headers",
            Self::ModifyBody => "modify_body",
            Self::BlockList => "block_list",
            Self::Anticache => "anticache",
            Self::Anticomp => "anticomp",
            Self::StickyCookie => "stickycookie",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|opt| opt.as_str() == name)
    }

    fn references_local_file(self, values: &[&str]) -> Result<bool, Error> {
        let name = self.as_str();
        match self {
            Self::MapLocal => Ok(!values.is_empty()),
            Self::ModifyHeaders | Self::ModifyBody => {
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
}

impl RuleOptions {
    /// The option names, for routing `--set name=value`.
    pub const NAMES: [&'static str; 8] = [
        StandardOption::MapLocal.as_str(),
        StandardOption::MapRemote.as_str(),
        StandardOption::ModifyHeaders.as_str(),
        StandardOption::ModifyBody.as_str(),
        StandardOption::BlockList.as_str(),
        StandardOption::Anticache.as_str(),
        StandardOption::Anticomp.as_str(),
        StandardOption::StickyCookie.as_str(),
    ];

    /// Returns `true` if setting `name` to `values` would reference any local filesystem path
    /// (parsed with the real rule separator syntax, before touching disk).
    pub fn references_local_file(name: &str, values: &[&str]) -> Result<bool, Error> {
        match StandardOption::from_name(name) {
            Some(option) => option.references_local_file(values),
            None => Ok(false),
        }
    }

    /// Sets an option from its textual form; list options take every value, the others
    /// exactly one. Values are checked by [`Rules::new`].
    pub fn set(&mut self, name: &str, values: &[&str]) -> Result<(), Error> {
        let option =
            StandardOption::from_name(name).ok_or_else(|| Error::UnknownOption(name.to_owned()))?;
        let list = || values.iter().map(|&value| value.to_owned()).collect();
        match option {
            StandardOption::MapLocal => self.map_local = list(),
            StandardOption::MapRemote => self.map_remote = list(),
            StandardOption::ModifyHeaders => self.modify_headers = list(),
            StandardOption::ModifyBody => self.modify_body = list(),
            StandardOption::BlockList => self.block_list = list(),
            StandardOption::Anticache | StandardOption::Anticomp | StandardOption::StickyCookie => {
                let [value] = values else {
                    return Err(invalid(name, &values.join(" "), "expected one value"));
                };
                match option {
                    StandardOption::Anticache => self.anticache = parse_bool(name, value)?,
                    StandardOption::Anticomp => self.anticomp = parse_bool(name, value)?,
                    StandardOption::StickyCookie => {
                        self.stickycookie = Some((*value).to_owned()).filter(|v| !v.is_empty());
                    }
                    _ => unreachable!(),
                }
            }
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
    anticache: Vec<RuleMeta>,
    anticomp: Vec<RuleMeta>,
    map_remote: Vec<Guarded<MapRemote>>,
    map_local: Vec<Guarded<MapLocal>>,
    modify_body: Vec<Guarded<ModifyBody>>,
    modify_headers: Vec<Guarded<ModifyHeaders>>,
    sticky_cookie: Vec<Guarded<StickyCookie>>,
    fields: Vec<Guarded<field::CompiledField>>,
    network: Vec<Guarded<network::CompiledNetwork>>,
    disabled: Vec<RuleDefinition>,
}

impl Rules {
    /// Parses the rules; fails on the first invalid one. `map_local` paths and `@file`
    /// replacements must exist.
    pub fn new(options: &RuleOptions) -> Result<Self, Error> {
        let mut rules = Self::from_options(options)?;
        rules.add_groups(&options.groups)?;
        Ok(rules)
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
        let meta = RuleMeta::plugin(&rule, gate);
        self.add(rule.filter, rule.kind, meta)
            .map_err(|reason| Error::InvalidRule {
                name: rule.name,
                reason,
            })
    }

    fn add(
        &mut self,
        filter: Option<Filter>,
        kind: RuleKind,
        meta: RuleMeta,
    ) -> Result<(), String> {
        match kind {
            RuleKind::MapLocal { url, path } => {
                self.map_local.push(Guarded {
                    rule: MapLocal::new(filter, &url, &path)?,
                    meta,
                });
            }
            RuleKind::MapRemote { url, replacement } => {
                self.map_remote.push(Guarded {
                    rule: MapRemote::new(filter, &url, &replacement)?,
                    meta,
                });
            }
            RuleKind::ModifyHeaders { name, value } => {
                let value = value.unwrap_or(Replacement::Literal(bytes::Bytes::new()));
                self.modify_headers.push(Guarded {
                    rule: ModifyHeaders::new(filter, name, value)?,
                    meta,
                });
            }
            RuleKind::ModifyBody {
                pattern,
                replacement,
            } => {
                self.modify_body.push(Guarded {
                    rule: ModifyBody::new(filter, &pattern, replacement)?,
                    meta,
                });
            }
            RuleKind::Block { status } => self.block_list.push(Guarded {
                rule: Block::new(filter, status)?,
                meta,
            }),
        }
        Ok(())
    }

    fn add_standard(
        &mut self,
        option: StandardOption,
        value: &str,
        meta: RuleMeta,
    ) -> Result<(), String> {
        match option {
            StandardOption::BlockList => self.block_list.push(Guarded {
                rule: Block::parse(value)?,
                meta,
            }),
            StandardOption::MapLocal => self.map_local.push(Guarded {
                rule: MapLocal::parse(value)?,
                meta,
            }),
            StandardOption::MapRemote => self.map_remote.push(Guarded {
                rule: MapRemote::parse(value)?,
                meta,
            }),
            StandardOption::ModifyHeaders => self.modify_headers.push(Guarded {
                rule: ModifyHeaders::parse(value)?,
                meta,
            }),
            StandardOption::ModifyBody => self.modify_body.push(Guarded {
                rule: ModifyBody::parse(value)?,
                meta,
            }),
            StandardOption::StickyCookie => self.sticky_cookie.push(Guarded {
                rule: StickyCookie::new(spec::parse_filter(value)?),
                meta,
            }),
            StandardOption::Anticache | StandardOption::Anticomp => {
                if !parse_bool(option.as_str(), value).map_err(|e| e.to_string())? {
                    return Err("use the rule switch to disable this option".into());
                }
                if option == StandardOption::Anticache {
                    self.anticache.push(meta);
                } else {
                    self.anticomp.push(meta);
                }
            }
        }
        Ok(())
    }

    fn from_options(options: &RuleOptions) -> Result<Self, Error> {
        let mut rules = Self::default();
        for (option, values) in [
            (StandardOption::BlockList, options.block_list.as_slice()),
            (StandardOption::MapRemote, options.map_remote.as_slice()),
            (StandardOption::MapLocal, options.map_local.as_slice()),
            (StandardOption::ModifyBody, options.modify_body.as_slice()),
            (
                StandardOption::ModifyHeaders,
                options.modify_headers.as_slice(),
            ),
        ] {
            for (index, value) in values.iter().enumerate() {
                let meta = RuleMeta::setting(option.as_str(), index, value);
                rules
                    .add_standard(option, value, meta)
                    .map_err(|reason| invalid(option.as_str(), value, reason))?;
            }
        }
        if options.anticache {
            rules.anticache.push(RuleMeta::setting(
                StandardOption::Anticache.as_str(),
                0,
                "true",
            ));
        }
        if options.anticomp {
            rules.anticomp.push(RuleMeta::setting(
                StandardOption::Anticomp.as_str(),
                0,
                "true",
            ));
        }
        if let Some(filter) = &options.stickycookie {
            let meta = RuleMeta::setting(StandardOption::StickyCookie.as_str(), 0, filter);
            rules
                .add_standard(StandardOption::StickyCookie, filter, meta)
                .map_err(|reason| invalid(StandardOption::StickyCookie.as_str(), filter, reason))?;
        }
        Ok(rules)
    }

    /// Returns the actual compiled definitions, including provider activation state.
    pub fn definitions(&self) -> Vec<RuleDefinition> {
        let mut definitions = Vec::new();
        definitions.extend(self.modify_headers.iter().map(|rule| rule.meta.snapshot()));
        definitions.extend(self.block_list.iter().map(|rule| rule.meta.snapshot()));
        definitions.extend(self.anticache.iter().map(RuleMeta::snapshot));
        definitions.extend(self.anticomp.iter().map(RuleMeta::snapshot));
        definitions.extend(self.map_remote.iter().map(|rule| rule.meta.snapshot()));
        definitions.extend(self.map_local.iter().map(|rule| rule.meta.snapshot()));
        definitions.extend(self.modify_body.iter().map(|rule| rule.meta.snapshot()));
        definitions.extend(self.sticky_cookie.iter().map(|rule| rule.meta.snapshot()));
        definitions.extend(self.fields.iter().map(|rule| rule.meta.snapshot()));
        definitions.extend(self.network.iter().map(|rule| rule.meta.snapshot()));
        definitions.extend(self.disabled.iter().cloned());
        definitions
    }

    /// Whether no rule is configured, so the addon would do nothing.
    pub fn is_empty(&self) -> bool {
        self.block_list.is_empty()
            && self.anticache.is_empty()
            && self.anticomp.is_empty()
            && self.map_remote.is_empty()
            && self.map_local.is_empty()
            && self.modify_body.is_empty()
            && self.modify_headers.is_empty()
            && self.sticky_cookie.is_empty()
            && self.fields.is_empty()
            && self.network.is_empty()
    }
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

    async fn http_connect(&self, flow: &mut HttpFlow) {
        network::apply(&self.network, flow, true);
    }

    async fn request_headers(&self, flow: &mut HttpFlow) {
        network::apply(&self.network, flow, false);
        field::apply(&self.fields, flow, RuleStage::RequestHeaders);
        modify_headers::apply(&self.modify_headers, flow, Side::Request).await;
        block_list::apply(&self.block_list, flow, RuleStage::RequestHeaders);
        for rule in &self.anticache {
            let removed = flow.request.headers.remove("if-modified-since")
                + flow.request.headers.remove("if-none-match");
            let outcome = if removed > 0 {
                RuleOutcome::Applied
            } else {
                RuleOutcome::Unchanged
            };
            rule.record(flow, RuleStage::RequestHeaders, outcome);
        }
        for rule in &self.anticomp {
            flow.request.headers.set("accept-encoding", "identity");
            rule.record(flow, RuleStage::RequestHeaders, RuleOutcome::Applied);
        }
        self.map_request(flow, RuleStage::RequestHeaders).await;
    }

    async fn request(&self, flow: &mut HttpFlow) {
        field::apply(&self.fields, flow, RuleStage::Request);
        block_list::apply(&self.block_list, flow, RuleStage::Request);
        self.map_request(flow, RuleStage::Request).await;
    }

    async fn response_headers(&self, flow: &mut HttpFlow) {
        if flow.error.is_none() {
            modify_headers::apply(&self.modify_headers, flow, Side::Response).await;
            field::apply(&self.fields, flow, RuleStage::ResponseHeaders);
        }
    }

    async fn response(&self, flow: &mut HttpFlow) {
        if flow.error.is_none() {
            modify_body::apply(&self.modify_body, flow, RuleStage::Response).await;
            field::apply(&self.fields, flow, RuleStage::Response);
        }
        for sticky in &self.sticky_cookie {
            let outcome = sticky.rule.response(flow, now());
            sticky.meta.record(flow, RuleStage::Response, outcome);
        }
    }
}

impl Rules {
    /// Body-dependent filters run in the later hook. Within either stage each rewrite
    /// sees the preceding rule's result, then file mapping can answer the request.
    async fn map_request(&self, flow: &mut HttpFlow, stage: RuleStage) {
        map_remote::apply(&self.map_remote, flow, stage);
        map_local::apply(&self.map_local, flow, stage).await;
        if stage == RuleStage::Request {
            modify_body::apply(&self.modify_body, flow, stage).await;
        }
        for sticky in &self.sticky_cookie {
            if sticky.rule.inspects_body() != (stage == RuleStage::Request) {
                continue;
            }
            let outcome = if request_pending(flow) {
                sticky.rule.request(flow, now())
            } else {
                RuleOutcome::Answered
            };
            sticky.meta.record(flow, stage, outcome);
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
