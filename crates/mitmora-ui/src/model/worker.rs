//! Finite blocking and async operations return their result to the UI without touching its state.

use std::future::Future;

use tokio::sync::oneshot;

pub(crate) fn run<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> oneshot::Receiver<T> {
    let (tx, rx) = oneshot::channel();
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn_blocking(move || drop(tx.send(work())));
        }
        // Headless consumers and tests may not have a runtime.
        Err(_) => drop(tx.send(work())),
    }
    rx
}

/// Runs a future on the ambient Tokio runtime (safe on both `current_thread` and
/// `multi_thread` runtimes), or on a temporary `current_thread` runtime when headless.
pub(crate) fn run_async<T: Send + 'static>(
    future: impl Future<Output = T> + Send + 'static,
) -> oneshot::Receiver<T> {
    let (tx, rx) = oneshot::channel();
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn(async move {
                let _ = tx.send(future.await);
            });
        }
        Err(_) => {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let _ = tx.send(rt.block_on(future));
            }
        }
    }
    rx
}
