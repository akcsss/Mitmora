//! Header templates expand once using only current exchange metadata. Cookie edits
//! preserve other pairs, duplicate fields and Set-Cookie attributes byte-for-byte.

use bytes::Bytes;
use mitmora_model::{Headers, HttpFlow, RuleOutcome};

#[derive(Debug)]
pub(super) struct Template(Vec<Part>);

#[derive(Debug)]
enum Part {
    Literal(String),
    ClientIp,
    Method,
    Host,
    Port,
    Scheme,
    Origin,
    Url,
    Path,
    Seconds,
    Millis,
}

impl Template {
    pub(super) fn parse(mut text: &str) -> Result<Self, String> {
        if !Headers::is_valid_value(text.as_bytes()) {
            return Err("Invalid header value".into());
        }
        let mut parts = Vec::new();
        while let Some((prefix, rest)) = text.split_once("{{") {
            let (name, tail) = rest.split_once("}}").ok_or("Unclosed header variable")?;
            if !prefix.is_empty() {
                parts.push(Part::Literal(prefix.to_owned()));
            }
            parts.push(match name.trim() {
                "client_ip" => Part::ClientIp,
                "method" => Part::Method,
                "host" => Part::Host,
                "port" => Part::Port,
                "scheme" => Part::Scheme,
                "origin" => Part::Origin,
                "url" => Part::Url,
                "path" => Part::Path,
                "timestamp" => Part::Seconds,
                "timestamp_ms" => Part::Millis,
                key => return Err(format!("Unknown header variable {key}")),
            });
            text = tail;
        }
        if !text.is_empty() {
            parts.push(Part::Literal(text.to_owned()));
        }
        Ok(Self(parts))
    }

    pub(super) fn render(&self, flow: &HttpFlow) -> Result<String, RuleOutcome> {
        let mut result = String::new();
        let request = &flow.request;
        let timestamp = super::super::now();
        for part in &self.0 {
            match part {
                Part::Literal(s) => result.push_str(s),
                Part::ClientIp => {
                    result.push_str(&flow.client_conn.peername.ip().to_canonical().to_string())
                }
                Part::Method => result.push_str(&request.method_str()),
                Part::Host => result.push_str(&request.host),
                Part::Port => result.push_str(&request.port.to_string()),
                Part::Scheme => result.push_str(&String::from_utf8_lossy(&request.scheme)),
                Part::Origin => {
                    let authority = mitmora_model::authority::host_port(
                        &request.scheme,
                        &request.host,
                        request.port,
                    );
                    if request.scheme.is_empty() {
                        result.push_str(&authority);
                    } else {
                        result.push_str(&String::from_utf8_lossy(&request.scheme));
                        result.push_str("://");
                        result.push_str(&authority);
                    }
                }
                Part::Url => result.push_str(&request.url()),
                Part::Path => result.push_str(&String::from_utf8_lossy(&request.path)),
                Part::Seconds => result.push_str(&(timestamp as u64).to_string()),
                Part::Millis => result.push_str(&((timestamp * 1000.0) as u64).to_string()),
            }
            if result.len() > 64 << 10 {
                return Err(RuleOutcome::InvalidValue);
            }
        }
        if !Headers::is_valid_value(result.as_bytes()) {
            return Err(RuleOutcome::InvalidValue);
        }
        Ok(result)
    }
}

pub(super) fn target(flow: &mut HttpFlow, response: bool) -> Result<&mut Headers, RuleOutcome> {
    if response {
        flow.response
            .as_mut()
            .map(|r| &mut r.headers)
            .ok_or(RuleOutcome::FilterMismatch)
    } else {
        Ok(&mut flow.request.headers)
    }
}

pub(super) fn cookie(
    headers: &mut Headers,
    response: bool,
    key: &str,
    value: &str,
) -> Result<(), RuleOutcome> {
    let name = if response { "set-cookie" } else { "cookie" };
    let mut fields = headers.fields().to_vec();
    let mut found = false;
    let mut changed = false;
    for (k, raw) in &mut fields {
        if !k.eq_ignore_ascii_case(name.as_bytes()) {
            continue;
        }
        let mut out = Vec::new();
        for (idx, pair) in raw.split(|&ch| ch == b';').enumerate() {
            if idx > 0 {
                out.push(b';');
            }
            if (!response || idx == 0)
                && let Some(eq) = pair.iter().position(|&ch| ch == b'=')
                && pair[..eq].trim_ascii() == key.as_bytes()
            {
                found = true;
                out.extend_from_slice(&pair[..=eq]);
                out.extend_from_slice(value.as_bytes());
            } else {
                out.extend_from_slice(pair);
            }
        }
        if out != raw.as_ref() {
            *raw = Bytes::from(out);
            changed = true;
        }
    }
    if !found {
        return Err(RuleOutcome::NoCookies);
    }
    if !changed {
        return Err(RuleOutcome::Unchanged);
    }
    *headers = Headers::from_fields(fields);
    Ok(())
}
