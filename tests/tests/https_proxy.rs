//! End-to-end HTTPS interception (the M2 demo): reqwest, trusting only the CA file Mitmora
//! wrote to its data directory, talks to an HTTPS hyper server through the runtime, and the
//! decrypted flow ends up in the store.
#![allow(clippy::unwrap_used, reason = "integration tests fail by panicking")]

use std::fs;

use mitmora_model::Flow;
use mitmora_runtime::{CaSource, Options};
use mitmora_tests::{spawn_echo_upstream_tls, start_runtime_with};
use mitmora_tls::CertificateAuthority;

#[tokio::test]
async fn https_requests_are_decrypted_and_recorded() {
    let server_ca = CertificateAuthority::generate("e2e server CA").unwrap();
    let upstream = spawn_echo_upstream_tls(&server_ca).await.unwrap();
    let data_dir = std::env::temp_dir().join(format!("mitmora-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&data_dir);
    let ca = CaSource::Directory {
        dir: data_dir.clone(),
        import_from: None,
    };
    // The upstream's CA is private to this test, so the proxy cannot verify it.
    let options = Options {
        ssl_insecure: true,
        ..Options::default()
    };
    let (runtime, proxy) = start_runtime_with(options, ca).await.unwrap();
    let ca_certificate = fs::read(data_dir.join("mitmproxy-ca-cert.pem")).unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", proxy.local_addr())).unwrap())
        .tls_certs_only([reqwest::Certificate::from_pem(&ca_certificate).unwrap()])
        .build()
        .unwrap();

    let url = format!("https://localhost:{}/secret?q=1", upstream.port());
    let response = client.post(&url).body("payload").send().await.unwrap();

    assert_eq!(response.text().await.unwrap(), "POST /secret?q=1 payload");
    let flows = runtime.store().list(0, 10);
    let Flow::Http(flow) = flows[0].as_ref() else {
        unreachable!()
    };
    assert_eq!(flow.request.url(), url);
    assert_eq!(flow.request.body.as_bytes(), b"payload");
    let client_tls = flow.client_conn.tls.as_ref().unwrap();
    assert_eq!(client_tls.sni.as_deref(), Some("localhost"));
    proxy.shutdown().await;
    fs::remove_dir_all(data_dir).unwrap();
}
