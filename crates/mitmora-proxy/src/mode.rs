//! Proxy mode specifications such as `regular`, `reverse:https://mitmora.com` or
//! `socks5@127.0.0.1:1080` (FR-MODE-011).
//!
//! Behaviour ported from mitmproxy `proxy/mode_specs.py` and `net/server_spec.py` (v12.2.3,
//! MIT). The syntax is `mode[:data][@[listen_host:]listen_port]`. Unlike mitmproxy, modes
//! without a listening socket (`local`, `tun`) never take a listen port, so a global
//! `listen_port` does not make them clash with other modes.

use std::fmt;

use mitmora_model::authority::{host_port, is_valid_host};

/// Why a mode specification is invalid; messages follow mitmproxy's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ModeError {
    /// The mode name is not known.
    #[error("unknown mode")]
    UnknownMode,
    /// The listen port is not a number from 0 to 65535.
    #[error("invalid port: {0}")]
    InvalidListenPort(String),
    /// The mode takes no data after `:`.
    #[error("mode takes no arguments")]
    TakesNoArguments,
    /// The scheme does not describe a supported upstream proxy.
    #[error("invalid upstream proxy scheme")]
    InvalidUpstreamScheme,
    /// Credentials and listener overrides cannot be part of an outbound address.
    #[error("expected an upstream host and port without credentials or listener overrides")]
    InvalidUpstreamAddress,
    /// The server specification does not have the form `[scheme://]host[:port][/]`.
    #[error("Invalid server specification: {0}")]
    InvalidServerSpec(String),
    /// The server scheme is not known.
    #[error("Invalid server scheme: {0}")]
    InvalidServerScheme(String),
    /// The server host is not a DNS name or IP address.
    #[error("Invalid hostname: {0}")]
    InvalidHostname(String),
    /// The server port is out of range.
    #[error("Invalid port: {0}")]
    InvalidServerPort(String),
    /// The scheme has no default port, so the specification must give one.
    #[error("Port specification missing.")]
    PortMissing,
}

/// The protocol of a server specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
    /// Plain HTTP.
    Http,
    /// HTTP over TLS.
    Https,
    /// SOCKS5 CONNECT with local DNS resolution.
    Socks5,
    /// SOCKS5 CONNECT with name resolution by the proxy.
    Socks5h,
    /// HTTP/3 over QUIC.
    Http3,
    /// Any protocol over TLS.
    Tls,
    /// Any protocol over DTLS.
    Dtls,
    /// Raw TCP.
    Tcp,
    /// Raw UDP.
    Udp,
    /// DNS.
    Dns,
    /// Raw QUIC.
    Quic,
}

impl Scheme {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "http" => Self::Http,
            "https" => Self::Https,
            "socks5" => Self::Socks5,
            "socks5h" => Self::Socks5h,
            "http3" => Self::Http3,
            "tls" => Self::Tls,
            "dtls" => Self::Dtls,
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "dns" => Self::Dns,
            "quic" => Self::Quic,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
            Scheme::Socks5 => "socks5",
            Scheme::Socks5h => "socks5h",
            Scheme::Http3 => "http3",
            Scheme::Tls => "tls",
            Scheme::Dtls => "dtls",
            Scheme::Tcp => "tcp",
            Scheme::Udp => "udp",
            Scheme::Dns => "dns",
            Scheme::Quic => "quic",
        }
    }

    fn default_port(self) -> Option<u16> {
        match self {
            Self::Http => Some(80),
            Self::Socks5 | Self::Socks5h => Some(1080),
            Self::Https | Self::Http3 | Self::Quic => Some(443),
            Self::Dns => Some(53),
            Self::Tls | Self::Dtls | Self::Tcp | Self::Udp => None,
        }
    }

    /// The transport a server for this scheme listens on.
    fn transport(self) -> Transport {
        match self {
            Self::Http3 | Self::Dtls | Self::Udp | Self::Quic => Transport::Udp,
            Self::Https | Self::Dns => Transport::Both,
            Self::Http | Self::Tls | Self::Tcp | Self::Socks5 | Self::Socks5h => Transport::Tcp,
        }
    }
}

/// A server or upstream proxy: `[scheme://]host[:port][/]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServerSpec {
    /// The protocol.
    pub scheme: Scheme,
    /// Host name or IP address (IPv6 without brackets).
    pub host: String,
    /// Port, the scheme's default if the specification has none.
    pub port: u16,
}

impl ServerSpec {
    /// Parses an outgoing proxy endpoint, never a listener override or URL with user info.
    pub fn upstream(spec: &str) -> Result<Self, ModeError> {
        if spec.contains('@') {
            return Err(ModeError::InvalidUpstreamAddress);
        }
        let server = Self::parse(spec, Scheme::Http)?;
        server.validate_upstream()?;
        Ok(server)
    }

    pub(crate) fn validate_upstream(&self) -> Result<(), ModeError> {
        if !matches!(
            self.scheme,
            Scheme::Http | Scheme::Https | Scheme::Socks5 | Scheme::Socks5h
        ) {
            return Err(ModeError::InvalidUpstreamScheme);
        }
        if self.port == 0 || !is_valid_host(&self.host) || self.host.contains('@') {
            return Err(ModeError::InvalidUpstreamAddress);
        }
        Ok(())
    }

    /// Parses a server specification; `default_scheme` applies when it names none.
    pub fn parse(spec: &str, default_scheme: Scheme) -> Result<Self, ModeError> {
        let invalid = || ModeError::InvalidServerSpec(spec.to_owned());
        let (scheme, rest) = match spec.split_once("://") {
            Some((name, rest)) if is_word(name) => (Some(name), rest),
            _ => (None, spec),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = split_server_address(rest).ok_or_else(invalid)?;
        let scheme = match scheme {
            None => default_scheme,
            Some(name) => Scheme::parse(name)
                .ok_or_else(|| ModeError::InvalidServerScheme(name.to_owned()))?,
        };
        if !is_valid_host(host) {
            return Err(ModeError::InvalidHostname(host.to_owned()));
        }
        let port = match port {
            Some(port) => port
                .parse()
                .map_err(|_| ModeError::InvalidServerPort(port.to_owned()))?,
            None => scheme.default_port().ok_or(ModeError::PortMissing)?,
        };
        Ok(Self {
            scheme,
            host: host.to_owned(),
            port,
        })
    }
}

impl fmt::Display for ServerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = self.scheme.as_str();
        write!(f, "{scheme}://{}", host_port(b"", &self.host, self.port))
    }
}

/// `\w+` in Python's (Unicode) `re`.
fn is_word(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Splits `host[:port]`, where an IPv6 host is bracketed, a port is all digits and a plain host
/// contains neither `:` nor `/`.
fn split_server_address(text: &str) -> Option<(&str, Option<&str>)> {
    let (host, port) = if let Some(bracketed) = text.strip_prefix('[') {
        let end = bracketed.rfind(']')?;
        let port = match &bracketed[end + 1..] {
            "" => None,
            rest => Some(rest.strip_prefix(':')?),
        };
        (&bracketed[..end], port)
    } else {
        match text.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        }
    };
    let digits = |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    let plain = |host: &str| !host.contains([':', '/']);
    let valid_host = !host.is_empty() && (text.starts_with('[') || plain(host));
    (valid_host && port.is_none_or(digits)).then_some((host, port))
}

/// What a mode's server listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
    /// TCP and UDP on the same port.
    Both,
}

/// A proxy mode and its configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Mode {
    /// An HTTP(S) proxy used through `CONNECT` or absolute-form requests.
    Regular,
    /// A transparent proxy (traffic redirected by the operating system).
    Transparent,
    /// A regular proxy forwarding through a fixed HTTP(S) or SOCKS5 proxy.
    Upstream(ServerSpec),
    /// A reverse proxy sending every request to one server.
    Reverse(ServerSpec),
    /// A SOCKSv5 proxy.
    Socks5,
    /// A DNS server.
    Dns,
    /// A WireGuard server; the data names the configuration file, if any.
    WireGuard(String),
    /// Capturing traffic of local processes; the data selects them.
    Local(String),
    /// A TUN interface; the data names it, if any.
    Tun(String),
}

impl Mode {
    fn parse(name: &str, data: &str) -> Result<Self, ModeError> {
        let no_data = |mode: Self| match data {
            "" => Ok(mode),
            _ => Err(ModeError::TakesNoArguments),
        };
        match name.to_ascii_lowercase().as_str() {
            "regular" => no_data(Self::Regular),
            "transparent" => no_data(Self::Transparent),
            "socks5" => no_data(Self::Socks5),
            "dns" => no_data(Self::Dns),
            "upstream" => ServerSpec::upstream(data).map(Self::Upstream),
            "reverse" => {
                let target = ServerSpec::parse(data, Scheme::Https)?;
                if matches!(target.scheme, Scheme::Socks5 | Scheme::Socks5h) {
                    return Err(ModeError::InvalidServerScheme(
                        target.scheme.as_str().to_owned(),
                    ));
                }
                Ok(Self::Reverse(target))
            }
            "wireguard" => Ok(Self::WireGuard(data.to_owned())),
            "local" => Ok(Self::Local(data.to_owned())),
            "tun" => Ok(Self::Tun(data.to_owned())),
            _ => Err(ModeError::UnknownMode),
        }
    }

    /// The mode's name in specifications, e.g. `reverse`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::Transparent => "transparent",
            Self::Upstream(_) => "upstream",
            Self::Reverse(_) => "reverse",
            Self::Socks5 => "socks5",
            Self::Dns => "dns",
            Self::WireGuard(_) => "wireguard",
            Self::Local(_) => "local",
            Self::Tun(_) => "tun",
        }
    }

    /// The port a server for this mode listens on unless told otherwise; `None` for modes
    /// without a listening socket.
    pub fn default_port(&self) -> Option<u16> {
        match self {
            Self::Socks5 => Some(1080),
            Self::Dns => Some(53),
            Self::Reverse(server) if server.scheme == Scheme::Dns => Some(53),
            Self::WireGuard(_) => Some(51820),
            Self::Local(_) | Self::Tun(_) => None,
            _ => Some(8080),
        }
    }

    /// What a server for this mode listens on.
    pub fn transport(&self) -> Transport {
        match self {
            Self::Reverse(server) => server.scheme.transport(),
            Self::WireGuard(_) => Transport::Udp,
            Self::Dns | Self::Local(_) | Self::Tun(_) => Transport::Both,
            _ => Transport::Tcp,
        }
    }

    /// Whether a reverse mode uses the runtime's raw datagram relay.
    pub fn is_datagram_reverse(&self) -> bool {
        matches!(self, Self::Reverse(target) if matches!(
            target.scheme, Scheme::Udp | Scheme::Dns | Scheme::Dtls | Scheme::Quic | Scheme::Http3
        ))
    }
}

/// A parsed mode specification; displayed as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ModeSpec {
    spec: String,
    mode: Mode,
    listen_host: Option<String>,
    listen_port: Option<u16>,
}

impl ModeSpec {
    /// Parses `mode[:data][@[listen_host:]listen_port]`.
    pub fn parse(spec: &str) -> Result<Self, ModeError> {
        let (head, listen_at) = match spec.rsplit_once('@') {
            Some((head, listen_at)) if !head.is_empty() => (head, Some(listen_at)),
            _ => (spec, None),
        };
        let (listen_host, listen_port) = match listen_at {
            None => (None, None),
            Some(listen_at) => {
                let (host, port) = match listen_at.rsplit_once(':') {
                    Some((host, port)) => (Some(host.to_owned()), port),
                    None => (None, listen_at),
                };
                let port = port
                    .parse()
                    .map_err(|_| ModeError::InvalidListenPort(port.to_owned()))?;
                (host, Some(port))
            }
        };
        let (name, data) = head.split_once(':').unwrap_or((head, ""));
        Ok(Self {
            spec: spec.to_owned(),
            mode: Mode::parse(name, data)?,
            listen_host,
            listen_port,
        })
    }

    /// The mode and its configuration.
    pub fn mode(&self) -> &Mode {
        &self.mode
    }

    /// The listen host given in the specification, else `default` (`listen_host`).
    pub fn listen_host<'a>(&'a self, default: &'a str) -> &'a str {
        self.listen_host.as_deref().unwrap_or(default)
    }

    /// The listen port given in the specification, else `default` (`listen_port`), else the
    /// mode's own default. `None` for modes without a listening socket.
    pub fn listen_port(&self, default: Option<u16>) -> Option<u16> {
        self.mode.default_port()?;
        self.listen_port.or(default).or(self.mode.default_port())
    }
}

impl fmt::Display for ModeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.spec)
    }
}

#[cfg(test)]
#[path = "mode_tests.rs"]
mod tests;
