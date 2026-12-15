//! User-facing terminal output of the xtask binary.
//!
//! The workspace denies `print_stdout`/`print_stderr` so that libraries log through `tracing`;
//! a build tool talks to its user directly, and this module is the only place doing so.
#![expect(
    clippy::print_stderr,
    reason = "xtask reports progress and errors on the terminal"
)]

/// Prints a progress line.
pub(crate) fn info(message: &str) {
    eprintln!("{message}");
}

/// Prints a step header, e.g. before running an external command.
pub(crate) fn step(message: &str) {
    eprintln!("\n==> {message}");
}

/// Prints an error line.
pub(crate) fn error(message: &str) {
    eprintln!("error: {message}");
}
