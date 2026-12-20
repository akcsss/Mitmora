//! Certificate onboarding page at `http://c.mitmora.com/` (FR-TLS-010).
//!
//! Serves a bilingual download page on `/` and the CA certificate at `/cert/pem` and
//! `/cert/cer`. The default host is a real public name, so clients that resolve names
//! themselves (WireGuard, local process capture) reach it as well as Wi-Fi proxy clients.
//! The request is answered inside the proxy: over WireGuard the name resolves to the proxy's
//! virtual host address and nothing is dialed, while transparent local capture may first
//! connect to the public address the client resolved. Over HTTPS the page is served under a
//! certificate from Mitmora's own CA, so a device that does not trust it yet gets a browser
//! warning first. `mitmora.local` (earlier releases) and `mitm.it` (mitmproxy) are aliases.

use async_trait::async_trait;
use bytes::Bytes;
use mitmora_model::authority::{host_port, is_valid_host};
use mitmora_model::{Headers, HttpFlow, Response};
use mitmora_proxy::Addon;

/// Default domain intercepted by the Mitmora onboarding addon.
pub const DEFAULT_ONBOARDING_HOST: &str = "c.mitmora.com";

/// A dedicated HTTPS navigation, separate from downloading the certificate.
pub const HTTPS_CHECK_PATH: &str = "/check-https";

/// Former and mitmproxy onboarding domains, accepted alongside the default host.
const ONBOARDING_ALIASES: [&str; 2] = ["mitmora.local", "mitm.it"];

/// Answers requests to [`Onboarding::host`] with the CA certificate download page.
#[derive(Debug, Clone)]
pub struct Onboarding {
    host: String,
    index: Bytes,
    cert_pem: Bytes,
}

impl Onboarding {
    /// Creates an onboarding addon serving `cert_pem` on `host` (usually [`DEFAULT_ONBOARDING_HOST`]).
    pub fn new(host: impl Into<String>, cert_pem: impl Into<Bytes>) -> Self {
        let host = host.into();
        // Never interpolate a client's Host header into the page.
        let check = if is_valid_host(&host) {
            format!(
                "https://{}{HTTPS_CHECK_PATH}",
                host_port(b"https", &host, 443)
            )
        } else {
            String::new()
        };
        Self {
            host,
            index: ONBOARDING_HTML.replace("{check_url}", &check).into(),
            cert_pem: cert_pem.into(),
        }
    }

    /// The intercepted onboarding hostname.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Every hostname answered: the configured host, plus the aliases when it is the default.
    pub fn hosts(&self) -> Vec<String> {
        let mut hosts = vec![self.host.clone()];
        if self.host.eq_ignore_ascii_case(DEFAULT_ONBOARDING_HOST) {
            hosts.extend(ONBOARDING_ALIASES.map(str::to_owned));
        }
        hosts
    }

    fn matches(&self, flow: &HttpFlow) -> bool {
        let host = flow.request.pretty_host();
        host.eq_ignore_ascii_case(&self.host)
            || (self.host.eq_ignore_ascii_case(DEFAULT_ONBOARDING_HOST)
                && ONBOARDING_ALIASES
                    .iter()
                    .any(|alias| host.eq_ignore_ascii_case(alias)))
    }

    fn build_response(&self, path: &str, secure: bool) -> Response {
        let route = path.split('?').next().unwrap_or(path);
        match route {
            "" | "/" | "/index.html" => html_response(self.index.clone()),
            HTTPS_CHECK_PATH if secure => html_response(HTTPS_OK.into()),
            "/cert/pem" => cert_response("mitmora-ca-cert.pem", self.cert_pem.clone()),
            "/cert/cer" => cert_response("mitmora-ca-cert.cer", self.cert_pem.clone()),
            _ => {
                let mut headers = Headers::new();
                headers.append("Content-Type", "text/plain; charset=utf-8");
                Response::new(404, headers, "Not Found")
            }
        }
    }
}

fn html_response(page: Bytes) -> Response {
    let mut headers = Headers::new();
    headers.append("Content-Type", "text/html; charset=utf-8");
    headers.append("Cache-Control", "no-store");
    Response::new(200, headers, page)
}

fn cert_response(filename: &str, cert: Bytes) -> Response {
    let mut headers = Headers::new();
    headers.append("Content-Type", "application/x-x509-ca-cert");
    headers.append(
        "Content-Disposition",
        format!("attachment; filename=\"{filename}\""),
    );
    headers.append("Cache-Control", "no-store");
    Response::new(200, headers, cert)
}

#[async_trait]
impl Addon for Onboarding {
    fn name(&self) -> &str {
        "onboarding"
    }

    async fn request(&self, flow: &mut HttpFlow) {
        if flow.response.is_some() || !self.matches(flow) {
            return;
        }
        let path = String::from_utf8_lossy(&flow.request.path);
        let secure = flow
            .client_conn
            .tls
            .as_ref()
            .is_some_and(|tls| tls.timestamp_tls_setup.is_some());
        flow.response = Some(self.build_response(&path, secure));
    }
}

const HTTPS_OK: &str = r#"<!DOCTYPE html>
<html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mitmora · HTTPS</title>
<body style="font:16px/1.6 system-ui;max-width:36rem;margin:12vh auto;padding:0 20px">
<h1>HTTPS 已连通 / Connected</h1>
<p>当前浏览器已通过 Mitmora 访问测试页。请在目标应用中再发起一次请求，并在桌面查看设备诊断。</p>
<p>This browser reached Mitmora over HTTPS. Retry in the app and check device diagnostics on the desktop.</p>
</body></html>"#;

const ONBOARDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mitmora CA Certificate</title>
<style>
  body { font-family: system-ui, -apple-system, "Microsoft YaHei", sans-serif; max-width: 680px; margin: 40px auto; padding: 0 20px; line-height: 1.6; color: #1f2937; }
  h1 { margin-bottom: 4px; }
  .sub { color: #6b7280; margin-top: 0; }
  .card { border: 1px solid #e5e7eb; border-radius: 10px; padding: 16px 20px; margin: 16px 0; }
  a.btn { display: inline-block; background: #2563eb; color: #fff; text-decoration: none; padding: 8px 16px; border-radius: 6px; margin-right: 10px; }
  a.btn:hover { background: #1d4ed8; }
</style>
</head>
<body>
  <h1>Mitmora 根证书安装 / CA Certificate</h1>
  <p class="sub">当前流量已通过 Mitmora 代理。请选择对应平台下载并信任根证书。</p>
  <div class="card">
    <h3>下载证书 / Download</h3>
    <p>
      <a class="btn" href="/cert/pem">下载 PEM (iOS / macOS / Linux)</a>
      <a class="btn" href="/cert/cer">下载 CER (Windows / Android)</a>
    </p>
  </div>
  <div class="card">
    <h3>安装说明 / Instructions</h3>
    <ul>
      <li><strong>Windows</strong>：下载 <code>.cer</code>，双击安装到“当前用户 → 受信任的根证书颁发机构”。</li>
      <li><strong>iOS</strong>：下载 <code>.pem</code> → 设置 → 已下载描述文件 → 安装 → 设置 → 通用 → 关于本机 → 证书信任设置 → 启用完全信任。</li>
      <li><strong>Android</strong>：下载 <code>.cer</code> → 设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书。</li>
    </ul>
    <a class="btn" href="{check_url}">测试 HTTPS / Test HTTPS</a>
    <p>如果浏览器提示证书错误，请检查证书信任设置。请勿跳过警告。</p>
    <p>If the browser warns about the certificate, check its trust settings. Do not bypass the warning.</p>
  </div>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use mitmora_model::{Body, ClientConn, Request, ServerConn};

    use super::*;

    fn make_flow(host: &str, path: &str) -> HttpFlow {
        let addr = SocketAddr::from(([127, 0, 0, 1], 12345));
        let mut headers = Headers::new();
        headers.append("Host", host.to_owned());
        let request = Request {
            host: host.into(),
            port: 80,
            method: Bytes::from_static(b"GET"),
            scheme: Bytes::from_static(b"http"),
            authority: Bytes::new(),
            path: Bytes::copy_from_slice(path.as_bytes()),
            http_version: Bytes::from_static(b"HTTP/1.1"),
            headers,
            body: Body::Empty,
            trailers: None,
            stream: false,
            timestamp_start: None,
            timestamp_end: None,
        };
        HttpFlow::new(
            ClientConn::new(addr, addr, 0.0),
            ServerConn::new(Some((host.into(), 80))),
            request,
            0.0,
        )
    }

    #[tokio::test]
    async fn serves_html_and_certificates_for_default_host_and_aliases() {
        let addon = Onboarding::new(
            DEFAULT_ONBOARDING_HOST,
            "-----BEGIN CERTIFICATE-----\nDEMO\n",
        );

        let mut index = make_flow("c.mitmora.com", "/");
        addon.request(&mut index).await;
        let resp = index.response.as_ref().unwrap();
        assert_eq!(resp.status_code, 200);
        assert!(String::from_utf8_lossy(resp.body.as_bytes()).contains("/cert/pem"));

        let mut pem = make_flow("mitmora.local", "/cert/pem");
        addon.request(&mut pem).await;
        let resp = pem.response.as_ref().unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(
            resp.headers.get_str("Content-Type"),
            Some("application/x-x509-ca-cert")
        );
        assert_eq!(resp.body.as_bytes(), b"-----BEGIN CERTIFICATE-----\nDEMO\n");

        for alias in ["mitm.it", "MITMORA.local"] {
            let mut legacy = make_flow(alias, "/");
            addon.request(&mut legacy).await;
            assert_eq!(legacy.response.as_ref().unwrap().status_code, 200);
        }
        assert_eq!(addon.hosts(), ["c.mitmora.com", "mitmora.local", "mitm.it"]);
        assert_eq!(
            Onboarding::new("cert.example.test", "").hosts(),
            ["cert.example.test"]
        );

        let mut other = make_flow("mitmora.com", "/");
        addon.request(&mut other).await;
        assert!(other.response.is_none());
    }
}
