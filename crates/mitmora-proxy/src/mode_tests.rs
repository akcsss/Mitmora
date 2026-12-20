//! Cases from mitmproxy `test/mitmproxy/proxy/test_mode_specs.py` and
//! `test/mitmproxy/net/test_server_spec.py` (v12.2.3).

use super::*;

fn parse(spec: &str) -> ModeSpec {
    ModeSpec::parse(spec).unwrap()
}

fn error(spec: &str) -> String {
    ModeSpec::parse(spec).unwrap_err().to_string()
}

fn server(spec: &str, default_scheme: Scheme) -> (Scheme, String, u16) {
    let server = ServerSpec::parse(spec, default_scheme).unwrap();
    (server.scheme, server.host, server.port)
}

#[test]
fn specs_split_into_mode_data_and_listen_address() {
    let spec = parse("reverse:https://mitmora.com/@127.0.0.1:443");
    assert_eq!(
        spec.to_string(),
        "reverse:https://mitmora.com/@127.0.0.1:443"
    );
    let server = ServerSpec {
        scheme: Scheme::Https,
        host: "mitmora.com".into(),
        port: 443,
    };
    assert_eq!(spec.mode(), &Mode::Reverse(server));
    assert_eq!(spec.listen_host(""), "127.0.0.1");
    assert_eq!(spec.listen_port(None), Some(443));
    assert_eq!(parse("REGULAR").mode(), &Mode::Regular);
    assert_eq!(
        parse("wireguard:foo.conf").mode(),
        &Mode::WireGuard("foo.conf".into())
    );
    assert_eq!(parse("tun:utun42").mode(), &Mode::Tun("utun42".into()));
}

#[test]
fn socks_proxy_endpoints_are_valid_only_as_upstreams() {
    let endpoint = ServerSpec::upstream("socks5h://[::1]").unwrap();
    assert_eq!(endpoint.to_string(), "socks5h://[::1]:1080");
    assert_eq!(
        parse("upstream:socks5h://[::1]@8100").mode(),
        &Mode::Upstream(endpoint)
    );
    assert!(ServerSpec::upstream("socks5://u:p@host").is_err());
    assert!(ServerSpec::upstream("socks5://host:0").is_err());
    assert!(ModeSpec::parse("reverse:socks5://host").is_err());
}

#[test]
fn invalid_specs_are_rejected_with_mitmproxy_messages() {
    assert_eq!(error("flibbel"), "unknown mode");
    assert_eq!(error("regular@invalid-port"), "invalid port: invalid-port");
    assert_eq!(error("regular@99999"), "invalid port: 99999");
    assert_eq!(error("regular:configuration"), "mode takes no arguments");
    assert_eq!(error("dns:invalid"), "mode takes no arguments");
    assert_eq!(
        error("upstream:dns://mitmora.com"),
        "invalid upstream proxy scheme"
    );
    assert_eq!(
        error("reverse:dtls://127.0.0.1"),
        "Port specification missing."
    );
}

#[test]
fn listen_addresses_fall_back_to_options_then_mode_defaults() {
    assert_eq!(parse("regular").listen_port(None), Some(8080));
    assert_eq!(parse("regular@1234").listen_port(None), Some(1234));
    assert_eq!(parse("regular").listen_port(Some(4424)), Some(4424));
    assert_eq!(parse("regular@1234").listen_port(Some(4424)), Some(1234));
    assert_eq!(parse("socks5").listen_port(None), Some(1080));
    assert_eq!(parse("wireguard@51821").listen_port(None), Some(51821));
    assert_eq!(
        parse("reverse:https://1.2.3.4").listen_port(None),
        Some(8080)
    );
    assert_eq!(parse("reverse:dns://8.8.8.8").listen_port(None), Some(53));
    assert_eq!(parse("local").listen_port(None), None);
    assert_eq!(
        parse("local").listen_port(Some(8080)),
        None,
        "local never listens"
    );

    assert_eq!(parse("regular").listen_host(""), "");
    assert_eq!(parse("regular@127.0.0.2:8080").listen_host(""), "127.0.0.2");
    assert_eq!(parse("regular").listen_host("127.0.0.3"), "127.0.0.3");
    assert_eq!(
        parse("regular@127.0.0.2:8080").listen_host("127.0.0.3"),
        "127.0.0.2"
    );
}

#[test]
fn modes_know_their_transport() {
    assert_eq!(parse("regular").mode().transport(), Transport::Tcp);
    assert_eq!(
        parse("reverse:https://host@443").mode().transport(),
        Transport::Both
    );
    assert_eq!(
        parse("reverse:http3://host@443").mode().transport(),
        Transport::Udp
    );
    assert_eq!(
        parse("reverse:tcp://host:1").mode().transport(),
        Transport::Tcp
    );
    assert_eq!(parse("wireguard").mode().transport(), Transport::Udp);
    assert_eq!(parse("dns").mode().transport(), Transport::Both);
}

#[test]
fn server_specs_parse_like_mitmproxy() {
    let https = Scheme::Https;
    let host = |name: &str| name.to_owned();
    assert_eq!(
        server("mitmora.com", https),
        (https, host("mitmora.com"), 443)
    );
    assert_eq!(
        server("http://mitmora.com", https),
        (Scheme::Http, host("mitmora.com"), 80)
    );
    let smtp = server("smtp.mitmora.com:25", Scheme::Tcp);
    assert_eq!(smtp, (Scheme::Tcp, host("smtp.mitmora.com"), 25));
    assert_eq!(
        server("http://127.0.0.1", https),
        (Scheme::Http, host("127.0.0.1"), 80)
    );
    assert_eq!(
        server("http://[::1]", https),
        (Scheme::Http, host("::1"), 80)
    );
    assert_eq!(
        server("http://[::1]/", https),
        (Scheme::Http, host("::1"), 80)
    );
    assert_eq!(server("https://[::1]/", https), (https, host("::1"), 443));
    assert_eq!(
        server("http://[::1]:8080", https),
        (Scheme::Http, host("::1"), 8080)
    );
}

#[test]
fn invalid_server_specs_are_rejected() {
    let error = |spec| {
        ServerSpec::parse(spec, Scheme::Https)
            .unwrap_err()
            .to_string()
    };
    assert_eq!(error(":"), "Invalid server specification: :");
    assert_eq!(error("ftp://mitmora.com"), "Invalid server scheme: ftp");
    assert_eq!(error("$$$"), "Invalid hostname: $$$");
    assert_eq!(error("mitmora.com:999999"), "Invalid port: 999999");
    assert_eq!(
        error("mitmora.com/path"),
        "Invalid server specification: mitmora.com/path"
    );
    assert_eq!(error("[::1"), "Invalid server specification: [::1");
    let tcp = ServerSpec::parse("mitmora.com", Scheme::Tcp).unwrap_err();
    assert_eq!(tcp, ModeError::PortMissing);
}
