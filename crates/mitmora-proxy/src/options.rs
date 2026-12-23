//! Proxy options. Names and meanings follow mitmproxy `options.py` and
//! `addons/proxyserver.py` (v12.2.3, MIT) so that `--set key=value` works the same way.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use crate::error::Error;
use crate::mode::{Mode, ModeSpec, ServerSpec, Transport};

/// Options understood by the engine.
///
/// Only the subset needed by the current milestone exists; more are added as features land.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Address to bind the proxy server to. Mitmora defaults to loopback (mitmproxy binds to all
    /// interfaces), so a fresh install is not an open proxy on the local network.
    pub listen_host: String,
    /// Port to bind the proxy servers to; `None` uses each mode's default (8080 for `regular`,
    /// 1080 for `socks5`, …). A port in the mode specification takes precedence.
    pub listen_port: Option<u16>,
    /// Proxy modes to run, as mode specifications (`regular`, `socks5@1080`, …); one server
    /// each.
    pub mode: Vec<String>,
    /// Reject requests with headers that could enable request smuggling.
    pub validate_inbound_headers: bool,
    /// Largest request or response body the proxy buffers, in bytes; `None` means unlimited.
    pub body_size_limit: Option<u64>,
    /// Bodies larger than this many bytes are forwarded while they arrive instead of being
    /// buffered; addons cannot modify them. `None` buffers every body.
    pub stream_large_bodies: Option<u64>,
    /// Keep streamed bodies, WebSocket and raw TCP connections in full rather than only their
    /// beginning (the first 64 KiB of a body, the first 1 MiB of a connection's messages).
    pub store_streamed_bodies: bool,
    /// Regular expressions for `host:port` destinations whose traffic is passed through without
    /// interception. Matched case-insensitively against the address and the TLS SNI.
    pub ignore_hosts: Vec<String>,
    /// The opposite of `ignore_hosts`: only matching destinations are intercepted.
    pub allow_hosts: Vec<String>,
    /// Record connections passed through because of `ignore_hosts`/`allow_hosts` as TCP flows.
    pub show_ignored_hosts: bool,
    /// Regular expressions for hosts (server address or TLS SNI, without port) whose traffic is
    /// treated as raw TCP, after TLS is intercepted.
    pub tcp_hosts: Vec<String>,
    /// Record connections that are not HTTP as TCP flows; when disabled, they are passed through
    /// unrecorded.
    pub rawtcp: bool,
    /// Default outbound proxy for regular and SOCKS5 listeners. A fixed upstream mode wins.
    pub upstream_proxy: Option<ServerSpec>,
    /// `username:password` for HTTP Basic or SOCKS5 username/password authentication.
    /// Applied only to the upstream handshake, never to recorded client requests.
    pub upstream_auth: Option<String>,
    /// Upstream proxy endpoint that [`Self::upstream_auth`] is bound to. When set, credentials
    /// are sent only to this exact proxy and never leaked to another listener's upstream.
    pub upstream_auth_server: Option<ServerSpec>,
    /// DNS server that resolves names for WireGuard clients; `None` resolves them like this
    /// computer does, with its hosts file and DNS server.
    pub dns_server: Option<SocketAddr>,
    /// Do not verify upstream server certificates.
    pub ssl_insecure: bool,
    /// Connect to the server before answering the client's TLS handshake, so the generated
    /// certificate can copy the names of the real one.
    pub upstream_cert: bool,
    /// Intercept WebSocket connections and record their messages; when disabled, upgraded
    /// connections are passed through as raw bytes.
    pub websocket: bool,
    /// Offer HTTP/2 to clients and servers; when disabled, intercepted TLS connections speak
    /// HTTP/1.1 only.
    pub http2: bool,
    /// Attribute clients on this machine to the process that opened the connection, where the
    /// proxy was given a [`crate::ProcessLookup`] (one OS lookup per accepted connection).
    pub client_process: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            listen_host: "127.0.0.1".to_owned(),
            listen_port: None,
            mode: vec!["regular".to_owned()],
            validate_inbound_headers: true,
            body_size_limit: None,
            stream_large_bodies: Some(16 * 1024 * 1024),
            store_streamed_bodies: false,
            ignore_hosts: Vec::new(),
            allow_hosts: Vec::new(),
            show_ignored_hosts: false,
            client_process: false,
            tcp_hosts: Vec::new(),
            rawtcp: true,
            upstream_proxy: None,
            upstream_auth: None,
            upstream_auth_server: None,
            dns_server: None,
            ssl_insecure: false,
            upstream_cert: true,
            websocket: true,
            http2: true,
        }
    }
}

/// Message content a WebSocket or TCP flow keeps unless `store_streamed_bodies` is set.
const KEPT_CONNECTION_CONTENT: usize = 1 << 20;

impl Options {
    /// How many bytes of messages a WebSocket or TCP flow keeps; `None` keeps everything.
    pub(crate) fn kept_connection_content(&self) -> Option<usize> {
        (!self.store_streamed_bodies).then_some(KEPT_CONNECTION_CONTENT)
    }

    /// Sets an option from its textual form, as given by one or more `--set name=value`.
    ///
    /// Like mitmproxy, a list option takes all values while other options take exactly one.
    pub fn set(&mut self, name: &str, values: &[&str]) -> Result<(), Error> {
        let list = |values: &[&str]| values.iter().map(|&value| value.to_owned()).collect();
        match name {
            "mode" => self.mode = list(values),
            "ignore_hosts" => self.ignore_hosts = list(values),
            "allow_hosts" => self.allow_hosts = list(values),
            "tcp_hosts" => self.tcp_hosts = list(values),
            _ => {
                let [value] = values else {
                    return Err(invalid(
                        name,
                        format!("expected one value, got {}", values.len()),
                    ));
                };
                self.set_scalar(name, value)?;
            }
        }
        Ok(())
    }

    fn set_scalar(&mut self, name: &str, value: &str) -> Result<(), Error> {
        let boolean = || parse_bool(value).ok_or_else(|| invalid(name, "not a boolean"));
        match name {
            "listen_host" => self.listen_host = value.to_owned(),
            "listen_port" => {
                self.listen_port = match value {
                    "" => None,
                    port => Some(port.parse().map_err(|_| invalid(name, "not a port"))?),
                };
            }
            "validate_inbound_headers" => self.validate_inbound_headers = boolean()?,
            "ssl_insecure" => self.ssl_insecure = boolean()?,
            "upstream_proxy" => {
                let next = (!value.is_empty())
                    .then(|| {
                        ServerSpec::upstream(value).map_err(|err| invalid(name, err.to_string()))
                    })
                    .transpose()?;
                if self.upstream_proxy != next {
                    self.upstream_auth = None;
                    self.upstream_auth_server = None;
                }
                self.upstream_proxy = next;
            }
            "upstream_auth" if value.is_empty() => {
                self.upstream_auth = None;
                self.upstream_auth_server = None;
            }
            "upstream_auth" => {
                // mitmproxy requires at least one character before a colon.
                if value.find(':').is_none_or(|colon| colon == 0) {
                    return Err(invalid(name, "expected username:password"));
                }
                self.upstream_auth = Some(value.to_owned());
                self.upstream_auth_server = self.default_auth_target();
            }
            "dns_server" => self.dns_server = optional_dns_server(name, value)?,
            "upstream_cert" => self.upstream_cert = boolean()?,
            "store_streamed_bodies" => self.store_streamed_bodies = boolean()?,
            "websocket" => self.websocket = boolean()?,
            "rawtcp" => self.rawtcp = boolean()?,
            "show_ignored_hosts" => self.show_ignored_hosts = boolean()?,
            "http2" => self.http2 = boolean()?,
            #[cfg(windows)]
            "client_process" => self.client_process = boolean()?,
            "body_size_limit" => self.body_size_limit = optional_size(name, value)?,
            "stream_large_bodies" => self.stream_large_bodies = optional_size(name, value)?,
            _ => return Err(Error::UnknownOption(name.to_owned())),
        }
        Ok(())
    }

    /// Returns credentials only when they are unambiguously bound to `server`.
    pub(crate) fn credentials_for(&self, server: &ServerSpec) -> Option<&str> {
        let auth = self.upstream_auth.as_deref()?;
        if let Some(bound) = &self.upstream_auth_server {
            return (bound == server).then_some(auth);
        }
        if self.upstream_proxy.as_ref() == Some(server) {
            return Some(auth);
        }
        // Unbound CLI/test credentials apply only when a single unique upstream endpoint exists.
        let mut unique: Option<ServerSpec> = self.upstream_proxy.clone();
        for raw in &self.mode {
            if let Ok(spec) = ModeSpec::parse(raw)
                && let Mode::Upstream(target) = spec.mode()
            {
                match &unique {
                    None => unique = Some(target.clone()),
                    Some(existing) if existing == target => {}
                    Some(_) => return None,
                }
            }
        }
        (unique.as_ref() == Some(server)).then_some(auth)
    }

    fn default_auth_target(&self) -> Option<ServerSpec> {
        if let Some(server) = &self.upstream_proxy {
            return Some(server.clone());
        }
        let mut unique: Option<ServerSpec> = None;
        for raw in &self.mode {
            if let Ok(spec) = ModeSpec::parse(raw)
                && let Mode::Upstream(target) = spec.mode()
            {
                match &unique {
                    None => unique = Some(target.clone()),
                    Some(existing) if existing == target => {}
                    Some(_) => return None,
                }
            }
        }
        unique
    }

    /// Checks that the options describe something the engine can run.
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(server) = &self.upstream_proxy {
            server
                .validate_upstream()
                .map_err(|err| invalid("upstream_proxy", err.to_string()))?;
        }
        let modes = self.modes()?;
        if let Some(spec) = modes.iter().find(|spec| !is_supported(spec.mode())) {
            return Err(Error::UnsupportedMode(spec.to_string()));
        }
        self.check_listen_addresses(&modes)
    }

    /// The parsed `mode` option.
    pub fn modes(&self) -> Result<Vec<ModeSpec>, Error> {
        self.mode
            .iter()
            .map(|spec| {
                ModeSpec::parse(spec).map_err(|source| Error::InvalidMode {
                    spec: spec.clone(),
                    source,
                })
            })
            .collect()
    }

    /// Where the server for `spec` listens; `None` for modes without a listening socket.
    pub fn listen_address(&self, spec: &ModeSpec) -> Option<(String, u16)> {
        let port = spec.listen_port(self.listen_port)?;
        Some((spec.listen_host(&self.listen_host).to_owned(), port))
    }

    /// Like mitmproxy, two servers cannot share an address and transport; port 0 (any free
    /// port) never clashes.
    fn check_listen_addresses(&self, modes: &[ModeSpec]) -> Result<(), Error> {
        let mut taken = HashSet::new();
        for spec in modes {
            let Some((host, port)) = self.listen_address(spec).filter(|(_, port)| *port != 0)
            else {
                continue;
            };
            let transports: &[Transport] = match spec.mode().transport() {
                Transport::Both => &[Transport::Tcp, Transport::Udp],
                Transport::Tcp => &[Transport::Tcp],
                Transport::Udp => &[Transport::Udp],
            };
            for transport in transports {
                if !taken.insert((host.clone(), port, *transport)) {
                    let host = if host.is_empty() { "0.0.0.0" } else { &host };
                    return Err(Error::DuplicateListenAddress(format!("{host}:{port}")));
                }
            }
        }
        Ok(())
    }
}

/// Whether the engine can run servers for `mode` yet.
fn is_supported(mode: &Mode) -> bool {
    matches!(
        mode,
        Mode::Regular
            | Mode::Upstream(_)
            | Mode::Socks5
            | Mode::WireGuard(_)
            | Mode::Local(_)
            | Mode::Reverse(_)
    )
}

/// An empty value means "no limit".
fn optional_size(name: &str, value: &str) -> Result<Option<u64>, Error> {
    if value.is_empty() {
        return Ok(None);
    }
    parse_size(value)
        .map(Some)
        .ok_or_else(|| invalid(name, "not a size"))
}

/// An IP address with an optional port (53 by default); an empty value means none.
fn optional_dns_server(name: &str, value: &str) -> Result<Option<SocketAddr>, Error> {
    if value.is_empty() {
        return Ok(None);
    }
    let server = value
        .parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, 53))
        .or_else(|_| value.parse())
        .ok()
        .filter(|server| !server.ip().is_unspecified() && server.port() != 0);
    server
        .map(Some)
        .ok_or_else(|| invalid(name, "expected an IP address such as 192.168.1.1"))
}

fn invalid(name: &str, reason: impl Into<String>) -> Error {
    Error::InvalidOption {
        name: name.to_owned(),
        reason: reason.into(),
    }
}

/// Parses a size such as `1024`, `10k` or `3m` (binary units `b`, `k`, `m`, `g`, `t`), like
/// mitmproxy `utils/human.py` `parse_size`.
pub fn parse_size(text: &str) -> Option<u64> {
    if let Ok(bytes) = text.parse() {
        return Some(bytes);
    }
    // Split off the last character, not the last byte: a multi-byte unit such as `5€` must
    // be rejected, not split inside the character.
    let unit_start = text.char_indices().next_back()?.0;
    let (number, unit) = text.split_at(unit_start);
    let shift = match unit {
        "b" => 0,
        "k" => 10,
        "m" => 20,
        "g" => 30,
        "t" => 40,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(1 << shift)
}

fn parse_bool(text: &str) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_use_binary_units() {
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("3k"), Some(3 * 1024));
        assert_eq!(parse_size("2m"), Some(2 * 1024 * 1024));
        assert_eq!(parse_size("1x"), None);
        assert_eq!(parse_size("5€"), None);
        assert_eq!(parse_size("€"), None);
        assert_eq!(parse_size("1ｋ"), None);
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("99999999999t"), None);
    }

    #[test]
    fn set_updates_known_options() {
        let mut options = Options::default();
        options.set("listen_port", &["9090"]).unwrap();
        options.set("body_size_limit", &["1m"]).unwrap();
        options.set("stream_large_bodies", &["10k"]).unwrap();
        options.set("validate_inbound_headers", &["false"]).unwrap();
        options.set("ssl_insecure", &["true"]).unwrap();
        options.set("websocket", &["false"]).unwrap();
        assert!(!options.websocket);
        assert_eq!(options.listen_port, Some(9090));
        assert_eq!(options.body_size_limit, Some(1024 * 1024));
        assert_eq!(options.stream_large_bodies, Some(10 * 1024));
        assert!(!options.validate_inbound_headers);
        assert!(options.ssl_insecure);
    }

    #[test]
    fn a_dns_server_is_an_address_with_an_optional_port() {
        let mut options = Options::default();
        for (value, server) in [
            ("192.0.2.1", Some("192.0.2.1:53")),
            ("192.0.2.1:5353", Some("192.0.2.1:5353")),
            ("2001:db8::1", Some("[2001:db8::1]:53")),
            ("", None),
        ] {
            options.set("dns_server", &[value]).unwrap();
            assert_eq!(options.dns_server, server.map(|text| text.parse().unwrap()));
        }
        for value in ["dns.mitmora.com", "192.0.2", "0.0.0.0", "192.0.2.1:0"] {
            assert!(options.set("dns_server", &[value]).is_err(), "{value}");
        }
    }

    #[test]
    fn list_options_take_every_value() {
        let mut options = Options::default();
        options.set("ignore_hosts", &["a", "b"]).unwrap();
        assert_eq!(options.ignore_hosts, ["a", "b"]);
    }

    #[test]
    fn set_rejects_unknown_and_invalid_values() {
        let mut options = Options::default();
        assert!(matches!(
            options.set("nope", &["1"]),
            Err(Error::UnknownOption(_))
        ));
        for (name, values) in [
            ("listen_port", &["70000"][..]),
            ("upstream_auth", &["nocolon"]),
            ("upstream_auth", &[":password"]),
            ("ssl_insecure", &["a", "b"]),
        ] {
            assert!(matches!(
                options.set(name, values),
                Err(Error::InvalidOption { .. })
            ));
        }
    }

    fn modes(modes: &[&str]) -> Options {
        Options {
            mode: modes.iter().map(|&mode| mode.to_owned()).collect(),
            ..Options::default()
        }
    }

    #[test]
    fn modes_must_parse_and_be_supported() {
        assert!(Options::default().validate().is_ok());
        let error = modes(&["regular", "nope"]).validate().unwrap_err();
        assert_eq!(
            error.to_string(),
            "Invalid proxy mode specification: nope (unknown mode)"
        );
        let error = modes(&["dns"]).validate().unwrap_err();
        assert!(matches!(error, Error::UnsupportedMode(mode) if mode == "dns"));
    }

    #[test]
    fn servers_cannot_share_a_listen_address() {
        assert!(
            modes(&["regular@8081", "regular@8082", "regular@0", "regular@0"])
                .validate()
                .is_ok()
        );
        let error = modes(&["regular", "regular@127.0.0.1:8080"])
            .validate()
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Cannot spawn multiple servers on the same address: 127.0.0.1:8080"
        );
        let options = Options {
            listen_port: Some(9000),
            ..modes(&["regular@1", "regular"])
        };
        let specs = options.modes().unwrap();
        assert_eq!(
            options.listen_address(&specs[0]),
            Some(("127.0.0.1".into(), 1))
        );
        assert_eq!(
            options.listen_address(&specs[1]),
            Some(("127.0.0.1".into(), 9000))
        );
    }

    #[test]
    fn credentials_stay_bound_to_their_target_proxy() {
        let mut options = Options::default();
        options
            .set("upstream_proxy", &["http://proxy-a.test:8080"])
            .unwrap();
        options.set("upstream_auth", &["alice:secret"]).unwrap();
        let a = ServerSpec::upstream("http://proxy-a.test:8080").unwrap();
        let b = ServerSpec::upstream("http://proxy-b.test:8080").unwrap();
        assert_eq!(options.credentials_for(&a), Some("alice:secret"));
        assert_eq!(options.credentials_for(&b), None);
        options
            .set("upstream_proxy", &["http://proxy-b.test:8080"])
            .unwrap();
        assert_eq!(options.upstream_auth, None);
        assert_eq!(options.credentials_for(&b), None);
    }
}
