//! Picking the processes to capture locally (FR-MODE-009).
//!
//! One application usually runs many processes, so the list is grouped by executable name.
//! Checking an application captures all of its processes, including ones started later;
//! checking a PID captures that process only. The selection becomes a comma-separated
//! mitmproxy_rs selector, e.g. `local:chrome.exe,1234`.

use std::collections::HashSet;

use mitmora_runtime::CaptureProcess;

/// One selected capture target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessTarget {
    /// Every process whose executable name contains this name.
    App(String),
    /// A single process.
    Pid(u32),
}

impl ProcessTarget {
    /// The selector understood by the redirector.
    pub fn selector(&self) -> String {
        match self {
            Self::App(name) => name.clone(),
            Self::Pid(pid) => pid.to_string(),
        }
    }
}

/// The processes of one application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessGroup {
    /// Executable name.
    pub name: String,
    /// Its processes (only those matching the search, if it matched by PID).
    pub pids: Vec<u32>,
    /// Whether it is shown expanded, because the user opened it or the search matched a PID.
    pub expanded: bool,
}

/// The process picker of the local capture card.
#[derive(Debug, Default)]
pub struct ProcessPicker {
    /// Search text: part of an executable name, or a PID.
    pub query: String,
    /// Checked targets, in the order they were checked.
    pub selected: Vec<ProcessTarget>,
    expanded: HashSet<String>,
}

impl ProcessPicker {
    /// The applications of `processes` matching the search, sorted by name (case-insensitive).
    pub fn groups(&self, processes: &[CaptureProcess]) -> Vec<ProcessGroup> {
        let query = self.query.trim().to_lowercase();
        let mut groups: Vec<ProcessGroup> = Vec::new();
        for process in processes {
            let name_matches = process.name.to_lowercase().contains(&query);
            let pid_matches = !query.is_empty() && process.pid.to_string().contains(&query);
            if !name_matches && !pid_matches {
                continue;
            }
            let expanded = self.expanded.contains(&process.name) || (pid_matches && !name_matches);
            match groups.iter_mut().find(|group| group.name == process.name) {
                Some(group) => {
                    group.pids.push(process.pid);
                    group.expanded |= expanded;
                }
                None => groups.push(ProcessGroup {
                    name: process.name.clone(),
                    pids: vec![process.pid],
                    expanded,
                }),
            }
        }
        groups.sort_by_cached_key(|group| group.name.to_lowercase());
        groups
    }

    /// Opens or closes the PID list of application `name`.
    pub fn toggle_expanded(&mut self, name: &str) {
        if !self.expanded.remove(name) {
            self.expanded.insert(name.to_owned());
        }
    }

    /// Whether application `name` as a whole is checked.
    pub fn app_selected(&self, name: &str) -> bool {
        self.selected
            .iter()
            .any(|target| matches!(target, ProcessTarget::App(app) if app == name))
    }

    /// Whether process `pid` itself is checked.
    pub fn pid_selected(&self, pid: u32) -> bool {
        self.selected.contains(&ProcessTarget::Pid(pid))
    }

    /// Checks or unchecks `group` as a whole; checking it replaces its individually checked
    /// PIDs, which it already covers.
    pub fn toggle_app(&mut self, group: &ProcessGroup) {
        if self.app_selected(&group.name) {
            self.selected
                .retain(|target| target != &ProcessTarget::App(group.name.clone()));
            return;
        }
        self.selected.retain(|target| match target {
            ProcessTarget::Pid(pid) => !group.pids.contains(pid),
            ProcessTarget::App(_) => true,
        });
        self.selected.push(ProcessTarget::App(group.name.clone()));
    }

    /// Checks or unchecks one process.
    pub fn toggle_pid(&mut self, pid: u32) {
        let target = ProcessTarget::Pid(pid);
        if self.pid_selected(pid) {
            self.selected.retain(|selected| selected != &target);
        } else {
            self.selected.push(target);
        }
    }

    /// Unchecks the target at `index` of [`ProcessPicker::selected`].
    pub fn remove(&mut self, index: usize) {
        if index < self.selected.len() {
            self.selected.remove(index);
        }
    }

    /// Unchecks everything.
    pub fn clear(&mut self) {
        self.selected.clear();
    }

    /// The search text, if it can be added as an application name that is not running yet:
    /// not a number, not already checked, and not the exact name of a listed application.
    pub fn custom_name(&self, processes: &[CaptureProcess]) -> Option<String> {
        let query = self.query.trim();
        let listed = processes.iter().any(|p| p.name.eq_ignore_ascii_case(query));
        let numeric = query.chars().all(|c| c.is_ascii_digit());
        let usable =
            !query.is_empty() && !numeric && !query.contains(',') && !query.starts_with('!');
        (usable && !listed && !self.app_selected(query)).then(|| query.to_owned())
    }

    /// Checks the search text as an application name and clears the search.
    pub fn add_custom(&mut self, processes: &[CaptureProcess]) {
        if let Some(name) = self.custom_name(processes) {
            self.selected.push(ProcessTarget::App(name));
            self.query.clear();
        }
    }

    /// The comma-separated selector of everything checked; `None` if nothing is.
    pub fn selector(&self) -> Option<String> {
        let parts: Vec<String> = self.selected.iter().map(ProcessTarget::selector).collect();
        (!parts.is_empty()).then(|| parts.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn processes() -> Vec<CaptureProcess> {
        [
            ("chrome.exe", 40),
            ("Code.exe", 7),
            ("chrome.exe", 12),
            ("WeChat.exe", 9123),
        ]
        .into_iter()
        .map(|(name, pid)| CaptureProcess {
            pid,
            name: name.into(),
        })
        .collect()
    }

    #[test]
    fn processes_group_by_application_and_search_by_name_or_pid() {
        let mut picker = ProcessPicker::default();
        let names = |picker: &ProcessPicker| -> Vec<(String, Vec<u32>, bool)> {
            let groups = picker.groups(&processes()).into_iter();
            groups.map(|g| (g.name, g.pids, g.expanded)).collect()
        };
        assert_eq!(
            names(&picker),
            [
                ("chrome.exe".into(), vec![40, 12], false),
                ("Code.exe".into(), vec![7], false),
                ("WeChat.exe".into(), vec![9123], false),
            ]
        );
        picker.query = "CHROME".into();
        assert_eq!(names(&picker), [("chrome.exe".into(), vec![40, 12], false)]);
        // A PID match shows only that process, already expanded.
        picker.query = "12".into();
        assert_eq!(
            names(&picker),
            [
                ("chrome.exe".into(), vec![12], true),
                ("WeChat.exe".into(), vec![9123], true),
            ]
        );
        picker.query.clear();
        picker.toggle_expanded("Code.exe");
        assert!(picker.groups(&processes())[1].expanded);
        picker.toggle_expanded("Code.exe");
        assert!(!picker.groups(&processes())[1].expanded);
    }

    #[test]
    fn checking_an_application_covers_its_pids_and_builds_the_selector() {
        let mut picker = ProcessPicker::default();
        assert_eq!(picker.selector(), None);
        let chrome = picker.groups(&processes())[0].clone();
        picker.toggle_pid(12);
        picker.toggle_pid(7);
        assert_eq!(picker.selector().as_deref(), Some("12,7"));
        picker.toggle_app(&chrome);
        assert_eq!(picker.selector().as_deref(), Some("7,chrome.exe"));
        assert!(picker.app_selected("chrome.exe") && !picker.pid_selected(12));
        picker.toggle_app(&chrome);
        picker.toggle_pid(7);
        assert_eq!(picker.selector(), None);

        // A program that is not running yet can be added by name.
        picker.query = "game.exe".into();
        assert_eq!(
            picker.custom_name(&processes()).as_deref(),
            Some("game.exe")
        );
        picker.add_custom(&processes());
        assert_eq!(picker.selector().as_deref(), Some("game.exe"));
        assert!(picker.query.is_empty());
        for query in ["", "123", "chrome.exe", "game.exe", "a,b", "!x"] {
            picker.query = query.into();
            assert_eq!(picker.custom_name(&processes()), None, "{query}");
        }
        picker.remove(0);
        picker.toggle_pid(40);
        picker.clear();
        assert!(picker.selected.is_empty());
    }
}
