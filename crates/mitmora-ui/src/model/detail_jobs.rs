//! Decoding and rendering large bodies of the selected flow off the UI thread.
//!
//! Small bodies render in the frame that selects them. Larger ones go to a worker thread;
//! the result is applied only if it belongs to the newest request for the flow still
//! selected, so a late result never replaces a newer view. A flow that changed while it was
//! rendered still shows that result, which is newer than what is on screen, and is then
//! rendered again: a response that keeps growing would never show otherwise.

use std::sync::{Arc, mpsc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use mitmora_model::{Body, Flow, FlowId, Headers};
use mitmora_runtime::{FlowService, InspectedBody, Runtime, SearchMatches};

use crate::model::images::{decode_image, is_image};
use crate::model::state::AppViewModel;
use crate::model::view_rows::RenderedBody;

/// Raw body bytes (request and response together) above which rendering moves off the UI
/// thread.
pub const BACKGROUND_RENDER_BYTES: usize = 256 << 10;

/// A rendering of one side, `None` if it failed.
pub(crate) type Rendered = Option<RenderedBody>;

/// The built-in view to render per side, `None` where a plugin view takes the side.
pub(crate) type Views = [Option<String>; 2];

/// What a worker produced for one request.
pub(crate) struct DetailResult {
    generation: u64,
    flow: Arc<Flow>,
    query: String,
    matches: SearchMatches,
    bodies: [InspectedBody; 2],
    /// Built-in renderings, `None` for a side left to a plugin view.
    rendered: [Option<Rendered>; 2],
}

/// Background detail work for the selected flow.
#[derive(Debug)]
pub struct DetailJobs {
    tx: mpsc::Sender<DetailResult>,
    rx: mpsc::Receiver<DetailResult>,
    generation: u64,
    pending: Option<(FlowId, Views)>,
    copy: Option<mpsc::Receiver<BodyCopy>>,
}

enum BodyCopy {
    Text {
        text: String,
        binary: bool,
        truncated: bool,
    },
    /// `None` if the image cannot be decoded.
    Image(Option<egui::ColorImage>),
}

impl std::fmt::Debug for DetailResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetailResult")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Default for DetailJobs {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            generation: 0,
            pending: None,
            copy: None,
        }
    }
}

impl DetailJobs {
    /// Whether a rendering is on its way.
    pub fn pending(&self) -> bool {
        self.pending.is_some() || self.copy_pending()
    }

    pub(crate) fn copy_pending(&self) -> bool {
        self.copy.is_some()
    }

    /// Whether `flow` is being rendered in the background.
    pub fn rendering(&self, flow: FlowId) -> bool {
        self.pending.as_ref().is_some_and(|(id, _)| *id == flow)
    }

    /// Forgets any rendering on its way.
    pub(crate) fn cancel(&mut self) {
        self.generation += 1;
        self.pending = None;
    }
}

/// Whether the bodies of `http` are large enough to render in the background.
pub(crate) fn is_large(http: &mitmora_model::HttpFlow) -> bool {
    let resp = http.response.as_ref();
    let stored = http
        .request
        .body
        .len()
        .saturating_add(resp.map_or(0, |r| r.body.len()));
    stored > BACKGROUND_RENDER_BYTES
        || expands(&http.request.headers, &http.request.body)
        || resp.is_some_and(|r| expands(&r.headers, &r.body))
}

/// Whether the stored size says little about the work: compressed gRPC messages are unpacked
/// while they are rendered.
fn expands(headers: &Headers, body: &Body) -> bool {
    !body.is_empty()
        && headers
            .get_str("grpc-encoding")
            .is_some_and(|encoding| !encoding.trim().eq_ignore_ascii_case("identity"))
}

impl AppViewModel {
    /// Copies a body: images as such, text as text and anything else as Base64.
    pub(crate) fn copy_http_body(&mut self, headers: &Headers, body: &Body) {
        if self.detail_jobs.copy_pending() || body.is_empty() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let runtime = Arc::clone(self.runtime());
        let (headers, body) = (headers.clone(), body.clone());
        let job = std::thread::Builder::new()
            .name("mitmora-copy-body".into())
            .spawn(move || {
                let bytes = runtime.decode_body(&headers, &body);
                let copy = match std::str::from_utf8(&bytes) {
                    // SVG images are text, too.
                    Ok(text) if !text.contains('\0') => BodyCopy::Text {
                        text: text.to_owned(),
                        binary: false,
                        truncated: body.is_truncated(),
                    },
                    _ if is_image(&headers) => {
                        let image = decode_image(&bytes, u32::MAX);
                        BodyCopy::Image(image.map(|(pixels, _, _)| pixels))
                    }
                    _ => BodyCopy::Text {
                        text: STANDARD.encode(&bytes),
                        binary: true,
                        truncated: body.is_truncated(),
                    },
                };
                let _ = tx.send(copy);
            });
        match job {
            Ok(_) => self.detail_jobs.copy = Some(rx),
            Err(error) => {
                self.notify_error(format!("{} · {error}", self.i18n.t("detail-copy-failed")))
            }
        }
    }

    pub(crate) fn poll_body_copy(&mut self) -> Option<egui::OutputCommand> {
        let result = self.detail_jobs.copy.as_ref()?.try_recv();
        if matches!(result, Err(mpsc::TryRecvError::Empty)) {
            return None;
        }
        self.detail_jobs.copy = None;
        match result {
            Ok(BodyCopy::Image(Some(image))) => {
                self.notify(self.i18n.t("images-copied"));
                Some(egui::OutputCommand::CopyImage(image))
            }
            Ok(BodyCopy::Image(None)) => {
                self.notify_error(self.i18n.t("images-copy-failed"));
                None
            }
            Ok(BodyCopy::Text {
                text,
                binary,
                truncated,
            }) if !text.is_empty() => {
                let key = match (truncated, binary) {
                    (true, true) => "detail-copy-prefix-base64",
                    (true, false) => "detail-copy-prefix",
                    (false, true) => "detail-copy-base64",
                    (false, false) => "mcp-copied",
                };
                self.notify(self.i18n.t(key));
                Some(egui::OutputCommand::CopyText(text))
            }
            _ => {
                self.notify_error(self.i18n.t("detail-copy-failed"));
                None
            }
        }
    }

    /// Starts decoding and rendering `flow` with `views` on a worker thread. Returns `false`
    /// when no thread could be started, so the caller renders in the frame instead.
    pub(crate) fn start_detail_job(&mut self, flow: Arc<Flow>, views: Views) -> bool {
        let Flow::Http(http) = flow.as_ref() else {
            return false;
        };
        // Coalesce updates of the flow while it is being rendered the same way, avoiding
        // redundant OS threads: a changed flow is rendered again once the result is in.
        let request = (http.id, views);
        if self.detail_jobs.pending.as_ref() == Some(&request) {
            return true;
        }
        let views = request.1.clone();
        self.detail_jobs.generation += 1;
        let generation = self.detail_jobs.generation;
        let runtime = Arc::clone(self.runtime());
        let tx = self.detail_jobs.tx.clone();
        let query = self.search_text.clone();
        let job_flow = Arc::clone(&flow);
        let spawned = std::thread::Builder::new()
            .name("mitmora-detail-render".into())
            .spawn(move || {
                let result = run(&runtime, generation, job_flow, &views, query);
                // The UI is gone if this fails; nothing left to do.
                let _ = tx.send(result);
            });
        if spawned.is_err() {
            return false;
        }
        self.detail_jobs.pending = Some(request);
        true
    }

    /// Applies finished background renderings. Returns whether anything changed.
    pub fn poll_detail_jobs(&mut self) -> bool {
        let mut changed = false;
        while let Ok(result) = self.detail_jobs.rx.try_recv() {
            if result.generation != self.detail_jobs.generation
                || self.selected_flow != Some(result.flow.id())
            {
                continue; // superseded
            }
            self.detail_jobs.pending = None;
            changed = true;
            let current = self.runtime().get(result.flow.id());
            let same_query = result.query == self.search_text;
            if let Flow::Http(http) = result.flow.as_ref()
                && current.is_some()
            {
                if same_query {
                    self.set_matches(result.matches);
                }
                self.apply_detail(http, result.bodies, result.rendered);
            }
            let up_to_date = current.is_some_and(|current| Arc::ptr_eq(&current, &result.flow));
            if !up_to_date || !same_query {
                self.refresh_selected_detail();
            }
        }
        changed
    }
}

pub(super) fn inspect(runtime: &Runtime, http: &mitmora_model::HttpFlow) -> [InspectedBody; 2] {
    let req = &http.request;
    [
        runtime.inspect_body(&req.headers, &req.body),
        http.response
            .as_ref()
            .map(|r| runtime.inspect_body(&r.headers, &r.body))
            .unwrap_or_default(),
    ]
}

fn run(
    runtime: &Runtime,
    generation: u64,
    flow: Arc<Flow>,
    views: &Views,
    query: String,
) -> DetailResult {
    let Flow::Http(http) = flow.as_ref() else {
        return DetailResult {
            generation,
            flow,
            query,
            matches: SearchMatches::default(),
            bodies: Default::default(),
            rendered: [None, None],
        };
    };
    let bodies = inspect(runtime, http);
    let req = &bodies[0].bytes;
    let resp = &bodies[1].bytes;
    let render = |view: &Option<String>, bytes: &[u8], headers: &mitmora_model::Headers| {
        view.as_ref().map(|view| {
            runtime
                .render_content(
                    Some(view),
                    bytes,
                    headers.get_str("content-type"),
                    headers.get_str("grpc-encoding"),
                )
                .map(|(id, view)| RenderedBody::new(id, view))
                .ok()
        })
    };
    let req_rendered = render(&views[0], req, &http.request.headers);
    let resp_rendered = http
        .response
        .as_ref()
        .and_then(|r| render(&views[1], resp, &r.headers));
    let matches = SearchMatches::collect(&flow, &query, req, resp);
    DetailResult {
        generation,
        flow,
        query,
        matches,
        bodies,
        rendered: [req_rendered, resp_rendered],
    }
}
