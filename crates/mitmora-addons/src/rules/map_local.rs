//! Map Local: answers requests from local files (`map_local`, FR-RULE-001).
//!
//! Behaviour ported from mitmproxy `addons/maplocal.py` (v12.2.3, MIT), with these
//! differences: a captured suffix starting with `/` is treated as relative (mitmproxy finds
//! no file for it), and the content type comes from a fixed table rather than the operating
//! system's MIME registry, so the answer is the same on every machine.

use std::path::{Path, PathBuf};

use bytes::Bytes;
use mitmora_filter::Filter;
use mitmora_model::urlencoded::percent_decode;
use mitmora_model::{Headers, HttpFlow, Response, RuleOutcome, RuleStage};
use regex::Regex;

use super::spec::parse_spec;
use super::{Guarded, SERVER, request_stage};

/// One `[/flow-filter]/url-regex/file-or-directory` rule.
#[derive(Debug)]
pub(crate) struct MapLocal {
    filter: Option<Filter>,
    url: Regex,
    /// An existing file or directory, made absolute.
    path: PathBuf,
}

impl MapLocal {
    pub(crate) fn parse(option: &str) -> Result<Self, String> {
        let spec = parse_spec(option)?;
        Self::new(spec.filter, spec.subject, Path::new(spec.replacement))
    }

    pub(crate) fn new(filter: Option<Filter>, url: &str, path: &Path) -> Result<Self, String> {
        let url = Regex::new(url)
            .map_err(|error| format!("Invalid regular expression {url:?} ({error})"))?;
        let path = std::path::absolute(path)
            .ok()
            .filter(|path| path.exists())
            .ok_or_else(|| format!("Invalid file path: {}", path.display()))?;
        Ok(Self { filter, url, path })
    }

    /// The files that may answer `url`, in order of preference; `None` if the rule does not
    /// apply to the flow.
    async fn candidates(&self, url: &str) -> Option<Vec<PathBuf>> {
        let found = self.url.captures(url)?;
        if tokio::fs::metadata(&self.path)
            .await
            .is_ok_and(|metadata| metadata.is_file())
        {
            return Some(vec![self.path.clone()]);
        }
        let suffix = match found.len() {
            1 => {
                let rest = found.get(0).map_or("", |all| &url[all.end()..]);
                rest.split('?').next().unwrap_or_default()
            }
            _ => found.get(1).map_or("", |group| group.as_str()),
        };
        Some(file_candidates(&self.path, suffix.trim_matches('/')))
    }
}

/// `suffix` and `suffix/index.html`, percent-decoded, then the same with unusual characters
/// replaced by `_`; just `index.html` for an empty suffix. Nothing if the suffix would leave
/// `root`.
fn file_candidates(root: &Path, suffix: &str) -> Vec<PathBuf> {
    if suffix.is_empty() {
        return vec![root.join("index.html")];
    }
    let decoded = percent_decode(suffix);
    let escaped: String = decoded
        .chars()
        .map(|c| match c {
            '0'..='9' | 'a'..='z' | 'A'..='Z' | '-' | '_' | '.' | '=' | '(' | ')' | ',' | '/' => c,
            _ => '_',
        })
        .collect();
    let mut suffixes = vec![decoded.clone(), format!("{decoded}/index.html")];
    if escaped != decoded {
        suffixes.extend([escaped.clone(), format!("{escaped}/index.html")]);
    }
    suffixes
        .iter()
        .map(|suffix| safe_join(root, suffix))
        .collect::<Option<_>>()
        .unwrap_or_default()
}

/// Joins `untrusted` (`/`-separated) to `root`, refusing parent references, drive letters,
/// backslashes and NUL (werkzeug `safe_join`).
fn safe_join(root: &Path, untrusted: &str) -> Option<PathBuf> {
    let mut path = root.to_path_buf();
    for segment in untrusted.split('/').filter(|segment| !segment.is_empty()) {
        let unsafe_segment =
            segment == ".." || segment.contains(['\\', ':', '\0']) || Path::new(segment).has_root();
        if unsafe_segment {
            return None;
        }
        path.push(segment);
    }
    Some(path)
}

/// Answers the request from the first rule that has a file for it; with a 404 if rules apply
/// but none of their files exist.
pub(crate) async fn apply(rules: &[Guarded<MapLocal>], flow: &mut HttpFlow, stage: RuleStage) {
    if rules.is_empty() {
        return;
    }
    let url = flow.request.pretty_url();
    let mut tried = Vec::new();
    for guarded in rules {
        let rule = &guarded.rule;
        if request_stage(rule.filter.as_ref()) != stage {
            continue;
        }
        if let Err(reason) = guarded.meta.check(stage, rule.filter.as_ref(), flow) {
            guarded.meta.record(flow, stage, reason);
            continue;
        }
        let Some(candidates) = rule.candidates(&url).await else {
            guarded
                .meta
                .record(flow, stage, RuleOutcome::PatternMismatch);
            continue;
        };
        for candidate in &candidates {
            if !tokio::fs::metadata(candidate)
                .await
                .is_ok_and(|metadata| metadata.is_file())
            {
                continue;
            }
            match tokio::fs::read(candidate).await {
                Ok(contents) if guarded.meta.is_active() => {
                    flow.response = Some(file_response(candidate, contents.into()));
                    break;
                }
                Ok(_) => break,
                Err(error) => {
                    tracing::warn!(path = %candidate.display(), %error, "cannot read file");
                    break;
                }
            }
        }
        let outcome = if flow.response.is_some() {
            RuleOutcome::Applied
        } else if !guarded.meta.is_active() {
            RuleOutcome::Disabled
        } else {
            tried.push((guarded, candidates));
            RuleOutcome::FileUnavailable
        };
        guarded.meta.record(flow, stage, outcome);
    }
    if flow.response.is_some() {
        return;
    }
    let tried: Vec<_> = tried
        .into_iter()
        .filter(|(guarded, _)| guarded.meta.is_active())
        .flat_map(|(_, candidates)| candidates)
        .collect();
    if !tried.is_empty() {
        tracing::info!(url, candidates = ?tried, "none of the local file candidates exist");
        flow.response = Some(Response::new(404, Headers::new(), Bytes::new()));
    }
}

fn file_response(path: &Path, contents: Bytes) -> Response {
    let mut headers: Headers = [("Server", SERVER)].into_iter().collect();
    if let Some(content_type) = content_type(path) {
        headers.append("Content-Type", content_type);
    }
    Response::new(200, headers, contents)
}

/// The content type of common web files, by extension.
fn content_type(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    let content_type = match extension.as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" | "map" => "application/json",
        "txt" | "md" => "text/plain",
        "csv" => "text/csv",
        "xml" => "text/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/vnd.microsoft.icon",
        "wasm" => "application/wasm",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        _ => return None,
    };
    Some(content_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_are_decoded_then_escaped_and_stay_inside_the_root() {
        let root = Path::new("root");
        assert_eq!(
            file_candidates(root, "a%20b"),
            [
                root.join("a b"),
                root.join("a b").join("index.html"),
                root.join("a_b"),
                root.join("a_b").join("index.html"),
            ]
        );
        assert_eq!(file_candidates(root, ""), [root.join("index.html")]);
        assert_eq!(
            file_candidates(root, "x/y.js"),
            [root.join("x").join("y.js"), root.join("x/y.js/index.html")]
        );
        for escape in ["../secret", "a/%2e%2e/b", "c:/windows", "a\\b"] {
            assert!(file_candidates(root, escape).is_empty(), "{escape}");
        }
    }

    #[test]
    fn common_extensions_have_a_content_type() {
        assert_eq!(
            content_type(Path::new("a/b.JSON")),
            Some("application/json")
        );
        assert_eq!(content_type(Path::new("a/b")), None);
    }
}
