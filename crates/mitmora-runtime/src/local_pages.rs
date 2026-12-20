//! DNS and HTTPS must agree on which destinations are served by the local certificate page.

use std::sync::Arc;

use crate::dns::virtual_host_answer;
use crate::plugins::{ONBOARDING_PLUGIN_ID, PluginManager};

#[derive(Clone)]
pub(crate) struct LocalPages {
    hosts: Arc<[String]>,
    plugins: Arc<PluginManager>,
}

impl LocalPages {
    pub(crate) fn new(hosts: Arc<[String]>, plugins: Arc<PluginManager>) -> Self {
        Self { hosts, plugins }
    }

    // Consult the live plugin only after a name match. Ordinary connections do not
    // take the plugin lock, and disabling the page applies to the next connection.
    pub(crate) fn serves(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|name| name.eq_ignore_ascii_case(host))
            && self.enabled()
    }

    pub(crate) fn answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let answer = virtual_host_answer(packet, &self.hosts)?;
        self.enabled().then_some(answer)
    }

    fn enabled(&self) -> bool {
        self.plugins
            .host()
            .loaded()
            .any(|plugin| plugin.descriptor().id().as_str() == ONBOARDING_PLUGIN_ID)
    }
}
