//! Which connections pass through without interception (`ignore_hosts` / `allow_hosts`) and
//! which are treated as raw TCP (`tcp_hosts`).
//!
//! Behaviour ported from mitmproxy `addons/next_layer.py` (`_ignore_connection`,
//! `_is_destination_in_hosts`, v12.2.3, MIT): every pattern is searched case-insensitively in
//! `host:port` strings built from the server address, its resolved IP, the TLS SNI and the
//! plain-HTTP `Host` header; `tcp_hosts` patterns in the server host and the SNI, without port.

use regex::{RegexSet, RegexSetBuilder};

use crate::error::Error;
use crate::options::Options;

/// Compiled `ignore_hosts`, `allow_hosts` and `tcp_hosts` patterns.
#[derive(Debug, Clone)]
pub(crate) struct HostFilter {
    ignore: RegexSet,
    allow: RegexSet,
    tcp: RegexSet,
}

impl HostFilter {
    pub(crate) fn new(options: &Options) -> Result<Self, Error> {
        Ok(Self {
            ignore: compile("ignore_hosts", &options.ignore_hosts)?,
            allow: compile("allow_hosts", &options.allow_hosts)?,
            tcp: compile("tcp_hosts", &options.tcp_hosts)?,
        })
    }

    /// Whether `ignore_hosts` or `allow_hosts` are set, so destinations must be checked.
    pub(crate) fn is_active(&self) -> bool {
        !(self.ignore.is_empty() && self.allow.is_empty())
    }

    /// Whether a connection to one of `hosts` (without port) is raw TCP.
    pub(crate) fn forces_tcp<'a>(&self, hosts: impl IntoIterator<Item = &'a str>) -> bool {
        !self.tcp.is_empty() && hosts.into_iter().any(|host| self.tcp.is_match(host))
    }

    /// Whether a connection known by `destinations` (each `host:port`) must not be
    /// intercepted.
    pub(crate) fn ignores<'a>(&self, destinations: impl IntoIterator<Item = &'a str>) -> bool {
        if !self.is_active() {
            return false;
        }
        let destinations: Vec<&str> = destinations.into_iter().collect();
        let not_allowed =
            !self.allow.is_empty() && !destinations.iter().any(|host| self.allow.is_match(host));
        not_allowed || destinations.iter().any(|host| self.ignore.is_match(host))
    }
}

fn compile(option: &str, patterns: &[String]) -> Result<RegexSet, Error> {
    RegexSetBuilder::new(patterns)
        .case_insensitive(true)
        .build()
        .map_err(|error| Error::InvalidOption {
            name: option.to_owned(),
            reason: error.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(ignore: &[&str], allow: &[&str]) -> HostFilter {
        let options = Options {
            ignore_hosts: ignore.iter().map(|&p| p.to_owned()).collect(),
            allow_hosts: allow.iter().map(|&p| p.to_owned()).collect(),
            ..Options::default()
        };
        HostFilter::new(&options).unwrap()
    }

    #[test]
    fn without_patterns_everything_is_intercepted() {
        assert!(!filter(&[], &[]).ignores(["mitmora.com:443"]));
    }

    #[test]
    fn ignore_hosts_search_any_destination_case_insensitively() {
        let filter = filter(&[r"^mitmora\.com:443$"], &[]);
        assert!(filter.ignores(["10.0.0.1:443", "MITMORA.com:443"]));
        assert!(!filter.ignores(["mitmora.com:8443"]));
    }

    #[test]
    fn allow_hosts_ignore_everything_else() {
        let filter = filter(&[], &["mitmora"]);
        assert!(!filter.ignores(["api.mitmora.com:443"]));
        assert!(filter.ignores(["other.org:443"]));
    }

    #[test]
    fn tcp_hosts_match_hosts_without_port() {
        let options = Options {
            tcp_hosts: vec![r"^mail\.".to_owned()],
            ..Options::default()
        };
        let filter = HostFilter::new(&options).unwrap();
        assert!(filter.forces_tcp(["10.0.0.1", "MAIL.mitmora.com"]));
        assert!(!filter.forces_tcp(["mitmora.com"]));
        assert!(!filter.is_active());
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        let options = Options {
            ignore_hosts: vec!["(".to_owned()],
            ..Options::default()
        };
        assert!(matches!(
            HostFilter::new(&options),
            Err(Error::InvalidOption { .. })
        ));
    }
}
