//! Where user-facing output goes and whether it is coloured.

use std::io::{IsTerminal as _, Write};

/// Destination of the flow dump: standard output.
pub(crate) fn flow_output() -> Box<dyn Write + Send> {
    Box::new(std::io::stdout())
}

/// Whether to colour the flow dump on stdout.
pub(crate) fn use_color_stdout() -> bool {
    std::io::stdout().is_terminal() && terminal_supports_color()
}

/// Whether to colour log output on stderr.
pub(crate) fn use_color_stderr() -> bool {
    std::io::stderr().is_terminal() && terminal_supports_color()
}

/// Honours `NO_COLOR`. On Windows, colour is only used in terminals known to process ANSI
/// sequences by default (Windows Terminal, or anything that sets `TERM`), because the classic
/// console host needs virtual-terminal mode switched on explicitly.
fn terminal_supports_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    !cfg!(windows) || std::env::var_os("WT_SESSION").is_some() || std::env::var_os("TERM").is_some()
}
