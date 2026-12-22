//! Per-exchange delay and response pacing. Framing and flow control stay in the transport.

use std::{io, time::Duration};

use bytes::Bytes;
use mitmora_model::{Headers, NetworkEffects};
use tokio::time::{Instant, sleep, sleep_until};

use crate::{body::BodySink, http1::Failure};

/// A simulated timeout or immediate disconnect never reaches the origin.
pub(crate) async fn before_forward(effects: NetworkEffects) -> Result<(), Failure> {
    if let Some(ms) = effects.timeout_ms {
        sleep(Duration::from_millis(ms)).await;
        return Err(Failure::silent("Simulated network timeout."));
    }
    if effects.delay_ms > 0 {
        sleep(Duration::from_millis(effects.delay_ms)).await;
    }
    if effects.disconnect_after == Some(0) {
        return Err(Failure::silent("Simulated disconnect."));
    }
    Ok(())
}

/// Throttle payload bytes, excluding chunk markers, HTTP/2 frames and trailers.
pub(crate) struct ResponseSink<S> {
    inner: S,
    effects: NetworkEffects,
    sent: u64,
    start: Option<Instant>,
}

impl<S: BodySink> ResponseSink<S> {
    pub(crate) fn new(inner: S, effects: NetworkEffects) -> Self {
        Self {
            inner,
            effects,
            sent: 0,
            start: None,
        }
    }

    pub(crate) async fn complete(
        mut self,
        body: Bytes,
        trailers: Option<&Headers>,
    ) -> io::Result<()> {
        if !body.is_empty() {
            self.send_data(body).await?;
        }
        self.finish(trailers).await
    }
}

#[derive(Debug, thiserror::Error)]
#[error("Simulated disconnect after {0} response bytes.")]
struct Disconnect(u64);

/// Preserve the distinction between an intentional cutoff and a lost client.
pub(crate) fn delivery_error(error: &io::Error) -> Option<String> {
    error
        .get_ref()?
        .downcast_ref::<Disconnect>()
        .map(ToString::to_string)
}

impl<S: BodySink> BodySink for ResponseSink<S> {
    async fn send_data(&mut self, mut data: Bytes) -> io::Result<()> {
        let rate = self.effects.bytes_per_second;
        let limit = self.effects.disconnect_after.unwrap_or(u64::MAX);
        if rate == 0 && limit == u64::MAX {
            return self.inner.send_data(data).await;
        }
        let chunk = if rate == 0 {
            u64::MAX
        } else {
            (rate / 20).clamp(1, 16 << 10)
        };
        while !data.is_empty() {
            let n = (data.len() as u64)
                .min(chunk)
                .min(limit.saturating_sub(self.sent));
            if n == 0 {
                return Err(io::Error::other(Disconnect(self.sent)));
            }
            self.sent += n;
            if rate != 0 {
                let duration = Duration::from_secs_f64(self.sent as f64 / rate as f64);
                sleep_until(*self.start.get_or_insert_with(Instant::now) + duration).await;
            }
            self.inner.send_data(data.split_to(n as usize)).await?;
            // Reaching `limit` (including `limit == body.len()`) terminates before the final
            // chunk marker, HTTP/2 END_STREAM or trailers so the peer observes a truncated stream.
            if self.sent == limit {
                return Err(io::Error::other(Disconnect(limit)));
            }
        }
        Ok(())
    }

    async fn finish(&mut self, trailers: Option<&Headers>) -> io::Result<()> {
        self.inner.finish(trailers).await
    }

    async fn closed(&mut self) {
        self.inner.closed().await;
    }
}
