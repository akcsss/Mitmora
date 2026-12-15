//! Availability of a plugin in a particular host generation.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A lease on a loaded plugin and its required dependencies in one host generation.
#[derive(Debug, Clone)]
pub struct PluginActivation(Arc<[Arc<AtomicBool>]>);

impl PluginActivation {
    pub(crate) fn new<'a>(
        retired: &Arc<AtomicBool>,
        disabled: Option<Arc<AtomicBool>>,
        required: impl Iterator<Item = &'a Self>,
    ) -> Self {
        let mut flags = vec![Arc::clone(retired)];
        flags.extend(disabled);
        for dependency in required {
            for flag in dependency.0.iter() {
                if !flags.iter().any(|existing| Arc::ptr_eq(existing, flag)) {
                    flags.push(Arc::clone(flag));
                }
            }
        }
        Self(flags.into())
    }

    /// Whether this plugin can still supply contributions or complete work.
    pub fn is_active(&self) -> bool {
        self.0.iter().all(|flag| !flag.load(Ordering::Acquire))
    }
}
