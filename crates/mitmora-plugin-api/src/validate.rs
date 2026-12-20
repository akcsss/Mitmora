//! The rules a descriptor must follow beyond its JSON shape. Every problem is collected, so
//! a plugin author fixes them in one go instead of one per attempt.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;

use crate::action::{CORE_ACTION_GROUPS, Text};
use crate::descriptor::{Origin, PluginKind, Raw};
use crate::error::{Error, Issue};
use crate::extension::{FlowHook, RawExtension, core_point};
use crate::id::{ExtensionPointName, LocalId};
use crate::permissions::FlowAccess;
use crate::resources::{KeymapDecl, LocaleDecl, ThemeDecl};
use crate::rule::{RuleAction, RuleDecl};

const MAX_NAME: usize = 100;

/// The extensions of core points that have a typed form.
#[derive(Clone, Debug, Default)]
pub(crate) struct Typed {
    pub(crate) flow_hooks: Vec<FlowHook>,
    pub(crate) rules: Vec<RuleDecl>,
    pub(crate) locales: Vec<LocaleDecl>,
    pub(crate) themes: Vec<ThemeDecl>,
    pub(crate) keymaps: Vec<KeymapDecl>,
}

/// Checks `raw` and returns its typed extensions.
pub(crate) fn descriptor(raw: &Raw, origin: Origin, kind: PluginKind) -> Result<Typed, Error> {
    let mut check = Checker::default();
    check.identity(raw, origin);
    check.dependencies(raw);
    check.extension_points(raw);
    let typed = check.extensions(raw, kind);
    check.actions(raw);
    check.code(raw, kind);
    match check.issues.is_empty() {
        true => Ok(typed),
        false => Err(Error::Invalid(check.issues)),
    }
}

#[derive(Default)]
struct Checker {
    issues: Vec<Issue>,
}

impl Checker {
    fn issue(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue {
            path: path.into(),
            message: message.into(),
        });
    }

    fn identity(&mut self, raw: &Raw, origin: Origin) {
        if raw.id.is_reserved() && origin != Origin::Bundled {
            self.issue(
                "id",
                "the `mitmora` namespace is reserved for bundled plugins",
            );
        }
        let name = raw.name.trim();
        if name.is_empty() || raw.name.chars().count() > MAX_NAME {
            self.issue("name", format!("give a name of 1 to {MAX_NAME} characters"));
        }
    }

    fn dependencies(&mut self, raw: &Raw) {
        let mut seen = BTreeSet::new();
        for (index, dependency) in raw.depends.iter().enumerate() {
            let path = format!("depends[{index}].id");
            if dependency.id == raw.id {
                self.issue(path, "a plugin cannot depend on itself");
            } else if !seen.insert(&dependency.id) {
                self.issue(path, format!("`{}` is listed twice", dependency.id));
            }
        }
    }

    fn extension_points(&mut self, raw: &Raw) {
        let mut seen = BTreeSet::new();
        for (index, point) in raw.extension_points.iter().enumerate() {
            let path = format!("extensionPoints[{index}].name");
            if point.name.namespace() != raw.id.as_str() {
                let message = format!(
                    "name the point after the plugin, such as `{}.{}`",
                    raw.id,
                    point.name.as_str().rsplit('.').next().unwrap_or_default()
                );
                self.issue(path, message);
            } else if !seen.insert(&point.name) {
                self.issue(path, format!("`{}` is declared twice", point.name));
            }
        }
    }

    /// Checks every extension and parses the typed ones.
    fn extensions(&mut self, raw: &Raw, kind: PluginKind) -> Typed {
        let mut typed = Typed::default();
        for (point, extensions) in &raw.extensions {
            let path = format!("extensions.\"{point}\"");
            if !self.point_is_usable(raw, kind, point, &path) {
                continue;
            }
            self.unique_extension_ids(extensions, &path);
            match point.as_str() {
                FlowHook::POINT => typed.flow_hooks = self.flow_hooks(extensions, &path),
                RuleDecl::POINT => typed.rules = self.rules(extensions, &path),
                LocaleDecl::POINT => typed.locales = self.locales(extensions, &path),
                ThemeDecl::POINT => typed.themes = self.themes(extensions, &path),
                KeymapDecl::POINT => typed.keymaps = self.keymaps(extensions, &path),
                "mitmora.bodyCodec" => self.check_body_codecs(raw, extensions, &path),
                "mitmora.filterPredicate" | "mitmora.codeGenerator" => {
                    self.require_flow_read(raw, point.as_str(), &path);
                }
                _ => {}
            }
        }
        typed
    }

    fn require_flow_read(&mut self, raw: &Raw, point: &str, path: &str) {
        if raw.permissions.flows < FlowAccess::Read {
            self.issue(
                path,
                format!("`{point}` extensions require `permissions.flows` of at least `read`"),
            );
        }
    }

    fn check_body_codecs(&mut self, raw: &Raw, extensions: &[RawExtension], path: &str) {
        self.require_flow_read(raw, "mitmora.bodyCodec", path);
        for (index, ext) in extensions.iter().enumerate() {
            let encodings_ok = ext
                .get("contentEncodings")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
                });
            let types_ok = ext
                .get("contentTypes")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
                });
            if !encodings_ok && !types_ok {
                self.issue(
                    format!("{path}[{index}]"),
                    "`mitmora.bodyCodec` must declare at least one non-empty entry in `contentEncodings` or `contentTypes`",
                );
            }
        }
    }

    /// Whether the plugin may extend `point`; reports why not.
    fn point_is_usable(
        &mut self,
        raw: &Raw,
        kind: PluginKind,
        point: &ExtensionPointName,
        path: &str,
    ) -> bool {
        if point.is_core() {
            let Some(core) = core_point(point) else {
                self.issue(
                    path,
                    format!("`{point}` is not an extension point of plugin API v1"),
                );
                return false;
            };
            if core.needs_code && kind == PluginKind::Resource {
                let message = format!("`{point}` extensions need code: add a script (`main`)");
                self.issue(path, message);
                return false;
            }
            return true;
        }
        let namespace = point.namespace();
        let own = namespace == raw.id.as_str();
        let declared = own && raw.extension_points.iter().any(|decl| decl.name == *point);
        let depended = raw
            .depends
            .iter()
            .any(|dependency| dependency.id.as_str() == namespace);
        match (own, declared, depended) {
            (true, true, _) | (false, _, true) => true,
            (true, false, _) => {
                self.issue(
                    path,
                    format!("declare `{point}` in `extensionPoints` first"),
                );
                false
            }
            (false, _, false) => {
                let message = format!("add `{namespace}`, which declares `{point}`, to `depends`");
                self.issue(path, message);
                false
            }
        }
    }

    fn unique_extension_ids(&mut self, extensions: &[RawExtension], path: &str) {
        let mut seen = BTreeSet::new();
        for (index, extension) in extensions.iter().enumerate() {
            match extension.get("id") {
                None => {}
                Some(Value::String(id)) if !seen.insert(id.as_str()) => {
                    self.issue(
                        format!("{path}[{index}].id"),
                        format!("`{id}` is used twice"),
                    );
                }
                Some(Value::String(_)) => {}
                Some(_) => self.issue(format!("{path}[{index}].id"), "the id must be a string"),
            }
        }
    }

    fn flow_hooks(&mut self, extensions: &[RawExtension], path: &str) -> Vec<FlowHook> {
        let mut hooks = Vec::new();
        for (index, extension) in extensions.iter().enumerate() {
            let path = format!("{path}[{index}]");
            let parsed = FlowHook::deserialize(Value::Object(extension.clone()));
            let hook = match parsed {
                Ok(hook) => hook,
                Err(error) => {
                    self.issue(path, error.to_string());
                    continue;
                }
            };
            let distinct: BTreeSet<_> = hook.hooks.iter().collect();
            if hook.hooks.is_empty() {
                self.issue(format!("{path}.hooks"), "name at least one stage");
            } else if distinct.len() != hook.hooks.len() {
                self.issue(format!("{path}.hooks"), "a stage is listed twice");
            }
            if hook.filter.trim().is_empty() {
                self.issue(
                    format!("{path}.match"),
                    "give a filter; `~all` matches every flow",
                );
            }
            hooks.push(hook);
        }
        hooks
    }

    fn rules(&mut self, extensions: &[RawExtension], path: &str) -> Vec<RuleDecl> {
        let mut rules = Vec::new();
        for (index, extension) in extensions.iter().enumerate() {
            let path = format!("{path}[{index}]");
            if let Some(rule) = self.rule(extension, &path) {
                rules.push(rule);
            }
        }
        rules
    }

    fn locales(&mut self, extensions: &[RawExtension], path: &str) -> Vec<LocaleDecl> {
        let mut out = Vec::new();
        for (index, extension) in extensions.iter().enumerate() {
            let item_path = format!("{path}[{index}]");
            match LocaleDecl::deserialize(Value::Object(extension.clone())) {
                Ok(decl) => {
                    if decl.code.trim().is_empty() {
                        self.issue(format!("{item_path}.code"), "give a BCP-47 locale code");
                    }
                    if !decl.resource.has_extension("ftl") {
                        self.issue(
                            format!("{item_path}.resource"),
                            "locale resource must be a `.ftl` Fluent file",
                        );
                    }
                    out.push(decl);
                }
                Err(error) => self.issue(item_path, error.to_string()),
            }
        }
        out
    }

    fn themes(&mut self, extensions: &[RawExtension], path: &str) -> Vec<ThemeDecl> {
        let mut out = Vec::new();
        for (index, extension) in extensions.iter().enumerate() {
            let item_path = format!("{path}[{index}]");
            match ThemeDecl::deserialize(Value::Object(extension.clone())) {
                Ok(decl) => {
                    if decl.name.trim().is_empty() {
                        self.issue(format!("{item_path}.name"), "give a theme display name");
                    }
                    if !decl.resource.has_extension("json") {
                        self.issue(
                            format!("{item_path}.resource"),
                            "theme resource must be a `.json` file",
                        );
                    }
                    out.push(decl);
                }
                Err(error) => self.issue(item_path, error.to_string()),
            }
        }
        out
    }

    fn keymaps(&mut self, extensions: &[RawExtension], path: &str) -> Vec<KeymapDecl> {
        let mut out = Vec::new();
        for (index, extension) in extensions.iter().enumerate() {
            let item_path = format!("{path}[{index}]");
            match KeymapDecl::deserialize(Value::Object(extension.clone())) {
                Ok(decl) => {
                    if decl.name.trim().is_empty() {
                        self.issue(format!("{item_path}.name"), "give a keymap display name");
                    }
                    if !decl.resource.has_extension("json") {
                        self.issue(
                            format!("{item_path}.resource"),
                            "keymap resource must be a `.json` file",
                        );
                    }
                    out.push(decl);
                }
                Err(error) => self.issue(item_path, error.to_string()),
            }
        }
        out
    }

    fn rule(&mut self, extension: &RawExtension, path: &str) -> Option<RuleDecl> {
        let mut fields = extension.clone();
        let id = fields.remove("id").map(LocalId::deserialize);
        let filter = fields.remove("match").map(Option::<String>::deserialize);
        let action = RuleAction::deserialize(Value::Object(fields));
        let id = match id {
            Some(Ok(id)) => Some(id),
            Some(Err(error)) => {
                self.issue(format!("{path}.id"), error.to_string());
                None
            }
            None => {
                self.issue(path, "missing field `id`");
                None
            }
        };
        let filter = match filter.transpose() {
            Ok(filter) => filter.flatten(),
            Err(error) => {
                self.issue(format!("{path}.match"), error.to_string());
                None
            }
        };
        let action = action
            .inspect_err(|error| self.issue(path, error.to_string()))
            .ok()?;
        self.rule_action(&action, path);
        Some(RuleDecl {
            id: id?,
            filter,
            action,
        })
    }

    fn rule_action(&mut self, action: &RuleAction, path: &str) {
        match action {
            RuleAction::ModifyHeaders { name, value, file } => {
                if name.trim().is_empty() {
                    self.issue(format!("{path}.name"), "give a header name");
                }
                if value.is_some() && file.is_some() {
                    self.issue(path, "give either `value` or `file`, not both");
                }
            }
            RuleAction::ModifyBody {
                replacement, file, ..
            } if replacement.is_some() && file.is_some() => {
                self.issue(path, "give either `replacement` or `file`, not both");
            }
            RuleAction::Block { status } if !(100..=999).contains(status) => {
                self.issue(
                    format!("{path}.status"),
                    "give a status code from 100 to 999",
                );
            }
            _ => {}
        }
    }

    fn actions(&mut self, raw: &Raw) {
        let mut seen = BTreeSet::new();
        let actions = raw.actions.iter().map(|action| &action.id).enumerate();
        let groups = raw.action_groups.iter().map(|group| &group.id).enumerate();
        let ids = actions
            .map(|(index, id)| ("actions", index, id))
            .chain(groups.map(|(index, id)| ("actionGroups", index, id)));
        for (list, index, id) in ids {
            if !seen.insert(id) {
                self.issue(
                    format!("{list}[{index}].id"),
                    format!("`{id}` is used twice"),
                );
            }
        }
        let own_groups: BTreeMap<&str, &[String]> = raw
            .action_groups
            .iter()
            .map(|group| (group.id.as_str(), group.groups.as_slice()))
            .collect();
        for (index, action) in raw.actions.iter().enumerate() {
            let path = format!("actions[{index}]");
            self.text(&format!("{path}.text"), &action.text);
            if let Some(description) = &action.description {
                self.text(&format!("{path}.description"), description);
            }
            self.group_refs(&path, &action.groups, &own_groups);
        }
        for (index, group) in raw.action_groups.iter().enumerate() {
            let path = format!("actionGroups[{index}]");
            self.text(&format!("{path}.text"), &group.text);
            self.group_refs(&path, &group.groups, &own_groups);
            if contains_itself(group.id.as_str(), &own_groups) {
                self.issue(format!("{path}.groups"), "the group ends up inside itself");
            }
        }
    }

    fn text(&mut self, path: &str, text: &Text) {
        if let Some(problem) = text.problem() {
            self.issue(path, problem);
        }
    }

    fn group_refs(&mut self, path: &str, groups: &[String], own: &BTreeMap<&str, &[String]>) {
        for (index, group) in groups.iter().enumerate() {
            if !CORE_ACTION_GROUPS.contains(&group.as_str()) && !own.contains_key(group.as_str()) {
                let message = format!(
                    "unknown group `{group}`: use one of {} or a group of this plugin",
                    CORE_ACTION_GROUPS.join(", ")
                );
                self.issue(format!("{path}.groups[{index}]"), message);
            }
        }
    }

    /// Rules that depend on whether the plugin has code.
    fn code(&mut self, raw: &Raw, kind: PluginKind) {
        match kind {
            PluginKind::Bundled if raw.main.is_some() => {
                self.issue(
                    "main",
                    "bundled plugins are implemented in Rust, not by a script",
                );
            }
            PluginKind::Script
                if raw
                    .main
                    .as_ref()
                    .is_some_and(|main| !main.has_extension("js")) =>
            {
                self.issue("main", "the entry point must be a `.js` file");
            }
            PluginKind::Resource if !raw.permissions.is_empty() => {
                self.issue(
                    "permissions",
                    "only plugins with a script (`main`) use permissions",
                );
            }
            _ => {}
        }
    }
}

/// Whether following `id`'s parent groups (within the plugin) leads back to `id`.
fn contains_itself(id: &str, own: &BTreeMap<&str, &[String]>) -> bool {
    let mut visited = BTreeSet::new();
    let mut pending: Vec<&str> = own
        .get(id)
        .into_iter()
        .flat_map(|g| g.iter())
        .map(String::as_str)
        .collect();
    while let Some(group) = pending.pop() {
        if group == id {
            return true;
        }
        if visited.insert(group)
            && let Some(parents) = own.get(group)
        {
            pending.extend(parents.iter().map(String::as_str));
        }
    }
    false
}
