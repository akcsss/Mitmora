//! Opt-in rendering diagnostics. Only checksums leave the UI, never pixels or input text.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

use egui::{Context, Event, Key, UserData, ViewportCommand};

use crate::model::ActivePage;

#[derive(Debug, PartialEq)]
struct WindowState {
    tray: bool,
    minimized: Option<bool>,
    focused: bool,
    page: ActivePage,
}

#[derive(Debug)]
struct Sample(u64);

#[derive(Default)]
pub(super) struct RenderProbe {
    updates: u64,
    previous: Option<WindowState>,
    last_sample: Option<Instant>,
}

impl RenderProbe {
    pub(super) fn observe(
        &mut self,
        ctx: &Context,
        frame: &eframe::Frame,
        tray: bool,
        page: ActivePage,
    ) {
        self.updates += 1;
        let update = self.updates;
        if let Some(gl) = frame.gl() {
            eframe::egui_glow::check_for_gl_error_even_in_release!(gl, "before paint");
        }
        let (state, manual, input) = ctx.input(|i| {
            for event in &i.events {
                if let Event::Screenshot {
                    user_data, image, ..
                } = event
                    && let Some(sample) = user_data
                        .data
                        .as_ref()
                        .and_then(|v| v.downcast_ref::<Sample>())
                {
                    let mut hash = DefaultHasher::new();
                    image.pixels.hash(&mut hash);
                    tracing::debug!(target: "mitmora_render", request = sample.0, update,
                        size = ?image.size, checksum = hash.finish(), "frame readback");
                }
            }
            let state = WindowState {
                tray,
                minimized: i.viewport().minimized,
                focused: i.focused,
                page,
            };
            let input = i.events.iter().any(|event| {
                matches!(
                    event,
                    Event::PointerButton { pressed: false, .. } | Event::Key { pressed: true, .. }
                )
            });
            (state, i.key_pressed(Key::F12), input)
        });
        let changed = self.previous.as_ref() != Some(&state);
        let elapsed = self.last_sample.map_or(Duration::MAX, |t| t.elapsed());
        // Never schedule a heartbeat: an idle or hidden window must stay asleep.
        let sample = !tray
            && state.minimized != Some(true)
            && (changed
                || manual
                || elapsed >= Duration::from_secs(60)
                || (input && elapsed >= Duration::from_secs(1)));
        if changed || sample {
            tracing::debug!(target: "mitmora_render", update, ?state, manual, sample, "UI update");
        }
        self.previous = Some(state);
        if sample {
            self.last_sample = Some(Instant::now());
            // eframe reads the painted buffer before SwapBuffers and delivers it on a later pass.
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(UserData::new(Sample(update))));
            ctx.request_repaint();
        }
    }
}
