//! Review operations whose scope can extend beyond the rows on screen.

use mitmora_runtime::{BatchFormat, FlowBatch, FlowService, HarSummary};

use super::{AppViewModel, PluginExporter};

/// Export format selected in the review modal: built-in or contributed by a plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExportTarget {
    Builtin(BatchFormat),
    Plugin(PluginExporter),
}

pub(crate) enum FlowReview {
    Clear,
    Export(FlowBatch, ExportTarget),
}

/// Information to display before an operation can proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewSummary {
    /// Current impact of clearing the entire store, including rows hidden by pause or filters.
    Clear {
        /// All stored flows.
        total: usize,
        /// Stored flows not shown in the current list.
        hidden: usize,
        /// Pending breakpoints that would be terminated.
        intercepted: usize,
    },
    /// Counts for the immutable selection that will be written.
    Export(HarSummary),
}

impl AppViewModel {
    pub(super) fn request_clear(&mut self) {
        if self.flow_review.is_none()
            && (!self.runtime().store().is_empty() || self.intercepted_count() > 0)
        {
            self.flow_review = Some(FlowReview::Clear);
        }
    }

    /// Clearing targets the live store. Exporting targets the snapshots taken on selection.
    pub fn review_summary(&self) -> Option<ReviewSummary> {
        match self.flow_review.as_ref()? {
            FlowReview::Clear => {
                let total = self.runtime().store().len();
                Some(ReviewSummary::Clear {
                    total,
                    hidden: total.saturating_sub(self.visible.len()),
                    intercepted: self.intercepted_count(),
                })
            }
            FlowReview::Export(export, _) => Some(ReviewSummary::Export(export.summary())),
        }
    }

    /// Discards a pending operation without affecting the store, selection or intercepts.
    pub fn cancel_flow_review(&mut self) {
        self.flow_review = None;
    }

    /// Consumes the current confirmation exactly once.
    pub fn confirm_flow_review(&mut self) {
        match self.flow_review.take() {
            Some(FlowReview::Clear) => {
                self.runtime().clear();
                self.forget_rows();
            }
            Some(FlowReview::Export(export, ExportTarget::Builtin(format))) => {
                self.save_export(export, format);
            }
            Some(FlowReview::Export(export, ExportTarget::Plugin(exporter))) => {
                self.save_plugin_export(export, exporter);
            }
            None => {}
        }
    }
}
