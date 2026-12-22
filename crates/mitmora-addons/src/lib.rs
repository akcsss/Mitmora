//! Built-in addons for Mitmora (layer L3).
//!
//! Interception, map local/remote, header and body rewriting, block list, anticache,
//! anticomp, sticky cookies, replay, console dump and the onboarding page.
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod console_dump;
mod decoding;
pub mod intercept;
pub mod onboarding;
pub mod rules;

pub use console_dump::{ConsoleDump, DumpOptions};
pub use intercept::Intercept;
pub use onboarding::{DEFAULT_ONBOARDING_HOST, HTTPS_CHECK_PATH, Onboarding};
pub use rules::{RuleOptions, Rules};
