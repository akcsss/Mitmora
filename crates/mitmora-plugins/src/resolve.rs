//! Which plugins can load, and in what order (FR-PLUG-002).
//!
//! A plugin loads after the plugins it depends on. It does not load when a required dependency
//! is missing, has an unsuitable version, is disabled or failed itself, or when the required
//! dependencies form a cycle. Optional dependencies only order the load when present; a
//! missing or unsuitable one is ignored, and so is an optional edge that would close a cycle.

use std::collections::HashMap;
use std::fmt;

use mitmora_filter::ParseError;
use mitmora_plugin_api::{Descriptor, PluginId, Version, VersionReq};

/// Whether a plugin is running.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginStatus {
    /// Loaded; its extensions are active.
    Loaded,
    /// Turned off by the user.
    Disabled,
    /// Could not be loaded.
    Failed(LoadFailure),
}

/// Why a plugin could not be loaded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LoadFailure {
    /// The script was stopped after repeated failures.
    #[error("stopped after consecutive runtime failures")]
    AutoDisabled,
    /// An earlier plugin has the same id.
    #[error("another plugin already uses this id")]
    DuplicateId,
    /// The plugin does not support this plugin API.
    #[error("needs plugin API {required}, but this Mitmora provides {provided}")]
    Incompatible {
        /// The API versions it supports.
        required: VersionReq,
        /// The API version of this build.
        provided: Version,
    },
    /// The `match` of a flow hook or rule is not a valid filter.
    #[error("the `match` of `{extension}` is invalid: {error}")]
    InvalidFilter {
        /// The extension id.
        extension: String,
        /// The syntax error.
        error: ParseError,
    },
    /// A required dependency is not installed.
    #[error("requires `{0}`, which is not installed")]
    Missing(PluginId),
    /// A required dependency has a version outside the required range.
    #[error("requires `{dependency}` {required}, but version {found} is installed")]
    WrongVersion {
        /// The dependency.
        dependency: PluginId,
        /// The versions that work.
        required: VersionReq,
        /// The installed version.
        found: Version,
    },
    /// A required dependency is disabled.
    #[error("requires `{0}`, which is disabled")]
    DependencyDisabled(PluginId),
    /// A required dependency could not be loaded.
    #[error("requires `{0}`, which could not be loaded")]
    DependencyFailed(PluginId),
    /// The plugin's required dependencies lead back to it.
    #[error("its dependencies form a cycle: {}", Path(.0))]
    Cycle(Vec<PluginId>),
    /// A script plugin failed to read or initialize its JavaScript entry point.
    #[error("script failed to load: {0}")]
    ScriptInit(String),
}

/// `a → b → a`.
struct Path<'a>(&'a [PluginId]);

impl fmt::Display for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, id) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(" → ")?;
            }
            write!(f, "{id}")?;
        }
        Ok(())
    }
}

/// The outcome for every plugin.
#[derive(Debug)]
pub(crate) struct Resolution {
    /// Indexed like the input.
    pub(crate) statuses: Vec<PluginStatus>,
    /// Indices of the loaded plugins, dependencies first.
    pub(crate) order: Vec<usize>,
}

/// Resolves `plugins`. `preset` holds a status already decided for a plugin (disabled, or a
/// failure found before resolution); the others load if their dependencies allow.
pub(crate) fn resolve(plugins: &[&Descriptor], preset: Vec<Option<PluginStatus>>) -> Resolution {
    let mut by_id = HashMap::new();
    for (index, plugin) in plugins.iter().enumerate() {
        by_id.entry(plugin.id()).or_insert(index);
    }
    let mut resolver = Resolver {
        plugins,
        by_id,
        state: preset
            .into_iter()
            .map(|status| status.map_or(State::Pending, State::Done))
            .collect(),
        stack: Vec::new(),
        cycles: HashMap::new(),
    };
    for index in 0..plugins.len() {
        resolver.visit(index);
    }
    let statuses: Vec<PluginStatus> = resolver
        .state
        .into_iter()
        .map(|state| match state {
            State::Done(status) => status,
            // Every plugin was visited to completion.
            State::Pending | State::Visiting => PluginStatus::Loaded,
        })
        .collect();
    let order = load_order(plugins, &resolver.by_id, &statuses);
    Resolution { statuses, order }
}

/// Orders the loaded plugins so each comes after its dependencies. Required edges always
/// count. An optional edge affects ordering as long as it does not close a cycle.
/// A plugin's eligibility to load depends only on required edges.
fn load_order(
    plugins: &[&Descriptor],
    by_id: &HashMap<&PluginId, usize>,
    statuses: &[PluginStatus],
) -> Vec<usize> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        New,
        Placing,
        Placed,
    }
    fn place(
        index: usize,
        plugins: &[&Descriptor],
        by_id: &HashMap<&PluginId, usize>,
        loaded: &[bool],
        marks: &mut [Mark],
        order: &mut Vec<usize>,
    ) {
        marks[index] = Mark::Placing;
        for dependency in plugins[index].depends() {
            let Some(&target) = by_id.get(&dependency.id) else {
                continue;
            };
            if !loaded[target]
                || marks[target] != Mark::New
                || !dependency.version.matches(plugins[target].version())
            {
                continue;
            }
            // An optional edge is skipped when the target needs, through required edges, a
            // plugin being placed: following it would break a required edge.
            if dependency.optional
                && requires_any(target, plugins, by_id, &|i| marks[i] == Mark::Placing)
            {
                continue;
            }
            place(target, plugins, by_id, loaded, marks, order);
        }
        marks[index] = Mark::Placed;
        order.push(index);
    }
    /// Whether `start` reaches, through required edges, a plugin matching `hit`.
    fn requires_any(
        start: usize,
        plugins: &[&Descriptor],
        by_id: &HashMap<&PluginId, usize>,
        hit: &dyn Fn(usize) -> bool,
    ) -> bool {
        let mut seen = vec![false; plugins.len()];
        let mut todo = vec![start];
        while let Some(index) = todo.pop() {
            for dependency in plugins[index].depends().iter().filter(|d| !d.optional) {
                if let Some(&target) = by_id.get(&dependency.id) {
                    if hit(target) {
                        return true;
                    }
                    if !seen[target] {
                        seen[target] = true;
                        todo.push(target);
                    }
                }
            }
        }
        false
    }
    let loaded: Vec<bool> = statuses
        .iter()
        .map(|status| *status == PluginStatus::Loaded)
        .collect();
    let mut marks = vec![Mark::New; plugins.len()];
    let mut order = Vec::new();
    for index in 0..plugins.len() {
        if loaded[index] && marks[index] == Mark::New {
            place(index, plugins, by_id, &loaded, &mut marks, &mut order);
        }
    }
    order
}

enum State {
    Pending,
    Visiting,
    Done(PluginStatus),
}

struct Resolver<'a> {
    plugins: &'a [&'a Descriptor],
    by_id: HashMap<&'a PluginId, usize>,
    state: Vec<State>,
    /// The plugins being visited, outermost first.
    stack: Vec<usize>,
    /// Plugins found to be part of a cycle, with the cycle.
    cycles: HashMap<usize, Vec<PluginId>>,
}

impl Resolver<'_> {
    fn visit(&mut self, index: usize) {
        if !matches!(self.state[index], State::Pending) {
            return;
        }
        self.state[index] = State::Visiting;
        self.stack.push(index);
        let mut status = self.check_dependencies(index);
        self.stack.pop();
        if let Some(cycle) = self.cycles.remove(&index) {
            status = PluginStatus::Failed(LoadFailure::Cycle(cycle));
        }
        self.state[index] = State::Done(status);
    }

    fn check_dependencies(&mut self, index: usize) -> PluginStatus {
        let plugins = self.plugins;
        // Optional dependencies never decide whether a plugin loads, only the load order.
        for dependency in plugins[index].depends().iter().filter(|d| !d.optional) {
            let Some(&target) = self.by_id.get(&dependency.id) else {
                return PluginStatus::Failed(LoadFailure::Missing(dependency.id.clone()));
            };
            let found = plugins[target].version();
            if !dependency.version.matches(found) {
                return PluginStatus::Failed(LoadFailure::WrongVersion {
                    dependency: dependency.id.clone(),
                    required: dependency.version.clone(),
                    found: found.clone(),
                });
            }
            if matches!(self.state[target], State::Visiting) {
                self.mark_cycle(target);
                return PluginStatus::Failed(LoadFailure::DependencyFailed(dependency.id.clone()));
            }
            self.visit(target);
            let blocked = match &self.state[target] {
                State::Done(PluginStatus::Loaded) => None,
                State::Done(PluginStatus::Disabled) => {
                    Some(LoadFailure::DependencyDisabled(dependency.id.clone()))
                }
                _ => Some(LoadFailure::DependencyFailed(dependency.id.clone())),
            };
            if let Some(reason) = blocked {
                return PluginStatus::Failed(reason);
            }
        }
        PluginStatus::Loaded
    }

    /// Records the cycle from `target` (on the stack) to the plugin being visited.
    fn mark_cycle(&mut self, target: usize) {
        let start = self
            .stack
            .iter()
            .position(|&index| index == target)
            .unwrap_or(0);
        let members = &self.stack[start..];
        let mut path: Vec<PluginId> = members
            .iter()
            .map(|&index| self.plugins[index].id().clone())
            .collect();
        path.push(self.plugins[target].id().clone());
        for &member in members {
            self.cycles.insert(member, path.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use mitmora_plugin_api::Origin;

    use super::*;

    fn plugin(id: &str, version: &str, depends: &str) -> Descriptor {
        let json = format!(
            r#"{{"id": "{id}", "name": "{id}", "version": "{version}",
                "compatibility": {{"apiVersion": "^1"}}, "depends": [{depends}]}}"#
        );
        Descriptor::parse(&json, Origin::External).unwrap()
    }

    fn statuses(
        plugins: &[Descriptor],
        preset: Vec<Option<PluginStatus>>,
    ) -> (Vec<String>, Vec<&str>) {
        let refs: Vec<&Descriptor> = plugins.iter().collect();
        let resolution = resolve(&refs, preset);
        let order = resolution
            .order
            .iter()
            .map(|&index| plugins[index].id().as_str())
            .collect();
        let statuses = resolution
            .statuses
            .iter()
            .map(|status| match status {
                PluginStatus::Loaded => "loaded".to_owned(),
                PluginStatus::Disabled => "disabled".to_owned(),
                PluginStatus::Failed(failure) => failure.to_string(),
            })
            .collect();
        (statuses, order)
    }

    #[test]
    fn dependencies_load_first() {
        let plugins = [
            plugin("app", "1.0.0", r#"{"id": "lib", "version": "^2"}"#),
            plugin("lib", "2.1.0", r#"{"id": "base"}"#),
            plugin("base", "1.0.0", ""),
        ];
        let (statuses, order) = statuses(&plugins, vec![None, None, None]);
        assert_eq!(statuses, ["loaded"; 3]);
        assert_eq!(order, ["base", "lib", "app"]);
    }

    #[test]
    fn unmet_required_dependencies_stop_a_plugin_and_its_dependents() {
        let plugins = [
            plugin("a", "1.0.0", r#"{"id": "missing"}"#),
            plugin("b", "1.0.0", r#"{"id": "c", "version": ">=2"}"#),
            plugin("c", "1.5.0", ""),
            plugin("d", "1.0.0", r#"{"id": "e"}"#),
            plugin("e", "1.0.0", ""),
            plugin("f", "1.0.0", r#"{"id": "a"}"#),
        ];
        let preset = vec![None, None, None, None, Some(PluginStatus::Disabled), None];
        let (statuses, order) = statuses(&plugins, preset);
        assert_eq!(
            statuses,
            [
                "requires `missing`, which is not installed",
                "requires `c` >=2, but version 1.5.0 is installed",
                "loaded",
                "requires `e`, which is disabled",
                "disabled",
                "requires `a`, which could not be loaded",
            ]
        );
        assert_eq!(order, ["c"]);
    }

    #[test]
    fn optional_dependencies_only_order_the_load() {
        let plugins = [
            plugin(
                "a",
                "1.0.0",
                r#"{"id": "b", "optional": true}, {"id": "gone", "optional": true}"#,
            ),
            plugin("b", "1.0.0", r#"{"id": "a", "optional": true}"#),
            plugin(
                "c",
                "1.0.0",
                r#"{"id": "d", "optional": true, "version": ">=9"}"#,
            ),
            plugin("d", "1.0.0", ""),
        ];
        let (statuses, order) = statuses(&plugins, vec![None; 4]);
        assert_eq!(statuses, ["loaded"; 4]);
        assert_eq!(
            order,
            ["b", "a", "c", "d"],
            "b first; the edge back to a is ignored"
        );
    }

    #[test]
    fn every_member_of_a_cycle_reports_it() {
        let plugins = [
            plugin("a", "1.0.0", r#"{"id": "b"}"#),
            plugin("b", "1.0.0", r#"{"id": "c"}"#),
            plugin("c", "1.0.0", r#"{"id": "a"}"#),
            plugin("d", "1.0.0", r#"{"id": "a"}"#),
        ];
        let (statuses, order) = statuses(&plugins, vec![None; 4]);
        let cycle = "its dependencies form a cycle: a → b → c → a";
        assert_eq!(statuses[..3], [cycle, cycle, cycle]);
        assert_eq!(statuses[3], "requires `a`, which could not be loaded");
        assert!(order.is_empty());
    }

    #[test]
    fn the_first_plugin_with_an_id_is_the_one_depended_on() {
        let plugins = [
            plugin("lib", "1.0.0", ""),
            plugin("lib", "2.0.0", ""),
            plugin("app", "1.0.0", r#"{"id": "lib", "version": "^1"}"#),
        ];
        let preset = vec![
            None,
            Some(PluginStatus::Failed(LoadFailure::DuplicateId)),
            None,
        ];
        let (statuses, order) = statuses(&plugins, preset);
        assert_eq!(
            statuses,
            ["loaded", "another plugin already uses this id", "loaded"]
        );
        assert_eq!(order, ["lib", "app"]);
    }

    #[test]
    fn a_mixed_cycle_has_the_same_outcome_in_every_scan_order() {
        let a = || plugin("a", "1.0.0", r#"{"id": "b"}"#);
        let b = || plugin("b", "1.0.0", r#"{"id": "a", "optional": true}"#);
        let (first, second) = ([a(), b()], [b(), a()]);
        let (forward, forward_order) = statuses(&first, vec![None; 2]);
        let (backward, backward_order) = statuses(&second, vec![None; 2]);
        assert_eq!(forward, ["loaded", "loaded"]);
        assert_eq!(backward, ["loaded", "loaded"]);
        // The required edge a → b always holds; the optional edge back is dropped.
        assert_eq!(forward_order, ["b", "a"]);
        assert_eq!(backward_order, ["b", "a"]);
    }
}
