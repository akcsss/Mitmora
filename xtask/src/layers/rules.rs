//! The architecture rules from `docs/ARCHITECTURE.md` §4, as data plus a pure checker.
//!
//! Keep this file in sync with the architecture document: changing a layer, adding a crate or
//! granting an exception requires updating the document (and an ADR for exceptions) first.

use std::fmt;

/// Layer of every workspace package. Lower numbers sit lower in the stack.
const LAYERS: &[(&str, u8)] = &[
    ("mitmora-model", 0),
    ("mitmora-proto", 1),
    ("mitmora-tls", 1),
    ("mitmora-filter", 1),
    ("mitmora-contentview", 1),
    ("mitmora-formats", 1),
    ("mitmora-plugin-api", 1),
    ("mitmora-proxy", 2),
    ("mitmora-store", 2),
    ("mitmora-capture", 2),
    ("mitmora-platform", 2),
    ("mitmora-addons", 3),
    ("mitmora-plugins", 3),
    ("mitmora-runtime", 4),
    ("mitmora-ui", 5),
    ("mitmora-mcp", 5),
    ("mitmora-cli", 6),
    ("mitmora-desktop", 6),
];

/// Packages outside the layer stack: they may depend on anything but nothing may depend on them.
const TOOLING: &[&str] = &["xtask", "mitmora-tests"];

/// Packages whose internal dependencies are restricted to an explicit list.
const ONLY_DEPENDS_ON: &[(&str, &[&str])] = &[
    ("mitmora-platform", &[]),
    ("mitmora-capture", &["mitmora-model"]),
    ("mitmora-ui", &["mitmora-model", "mitmora-runtime"]),
    ("mitmora-mcp", &["mitmora-model", "mitmora-runtime"]),
];

/// External crates that may only be depended on (normal/build) by the listed packages.
const CONFINED_EXTERNAL: &[(&str, &[&str])] = &[
    ("mitmproxy", &["mitmora-capture"]),
    ("eframe", &["mitmora-ui"]),
    ("egui", &["mitmora-ui"]),
    ("egui_extras", &["mitmora-ui"]),
    ("rmcp", &["mitmora-mcp"]),
    ("rquickjs", &["mitmora-plugins"]),
    ("windows", &["mitmora-platform"]),
    ("windows-sys", &["mitmora-platform"]),
    ("winreg", &["mitmora-platform"]),
    ("anyhow", &["mitmora-cli", "mitmora-desktop", "xtask"]),
];

/// External crates a package must never depend on (normal/build).
const FORBIDDEN_EXTERNAL: &[(&str, &[&str])] = &[("mitmora-model", &["tokio"])];

/// Packages allowed to contain unsafe code (they must not use `#![forbid(unsafe_code)]`).
const UNSAFE_ALLOWED: &[&str] = &["mitmora-platform", "mitmora-capture"];

/// Approved violations of the layer rules: `(from, to, ADR reference)`. Empty on purpose.
const EXCEPTIONS: &[(&str, &str, &str)] = &[];

/// Kind of a declared dependency, as reported by `cargo metadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DepKind {
    Normal,
    Build,
    Dev,
}

/// A dependency declared in a package manifest.
#[derive(Debug, Clone)]
pub(crate) struct Dependency {
    pub(crate) name: String,
    pub(crate) kind: DepKind,
}

/// A workspace package with the facts the rules need.
#[derive(Debug, Clone)]
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) dependencies: Vec<Dependency>,
    /// Crate roots (`lib.rs`, `main.rs`, ...) that lack `#![forbid(unsafe_code)]`.
    pub(crate) roots_without_forbid_unsafe: Vec<String>,
}

/// One broken rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Violation {
    pub(crate) package: String,
    pub(crate) message: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.package, self.message)
    }
}

fn layer_of(name: &str) -> Option<u8> {
    LAYERS.iter().find(|(n, _)| *n == name).map(|(_, l)| *l)
}

fn is_internal(name: &str) -> bool {
    layer_of(name).is_some() || TOOLING.contains(&name)
}

fn lookup<'a>(table: &'a [(&str, &'a [&'a str])], key: &str) -> Option<&'a [&'a str]> {
    table.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

/// Checks every package against the architecture rules and returns all violations.
pub(crate) fn check(packages: &[Package]) -> Vec<Violation> {
    let mut violations = Vec::new();
    for package in packages {
        let mut report = |message: String| {
            violations.push(Violation {
                package: package.name.clone(),
                message,
            });
        };
        if !is_internal(&package.name) {
            report("package is not in the layer table of xtask/src/layers/rules.rs".into());
            continue;
        }
        for dep in &package.dependencies {
            if is_internal(&dep.name) {
                check_internal(&package.name, dep, &mut report);
            } else if dep.kind != DepKind::Dev {
                check_external(&package.name, &dep.name, &mut report);
            }
        }
        check_unsafe(package, &mut report);
    }
    violations
}

fn check_internal(from: &str, dep: &Dependency, report: &mut impl FnMut(String)) {
    let to = dep.name.as_str();
    if EXCEPTIONS.iter().any(|(f, t, _)| *f == from && *t == to) {
        return;
    }
    if TOOLING.contains(&to) {
        report(format!("must not depend on tooling package `{to}`"));
        return;
    }
    if let Some(allowed) = lookup(ONLY_DEPENDS_ON, from)
        && !allowed.contains(&to)
    {
        report(format!(
            "may only depend on {allowed:?} among Mitmora crates, found `{to}`"
        ));
        return;
    }
    // Tooling packages sit outside the stack and may use any layer.
    let Some(from_layer) = layer_of(from) else {
        return;
    };
    let Some(to_layer) = layer_of(to) else { return };
    if to_layer >= from_layer {
        report(format!(
            "L{from_layer} crate must not depend on `{to}` (L{to_layer}); \
             dependencies must point to a strictly lower layer"
        ));
    }
}

fn check_external(from: &str, to: &str, report: &mut impl FnMut(String)) {
    if let Some(allowed) = lookup(CONFINED_EXTERNAL, to)
        && !allowed.contains(&from)
    {
        report(format!(
            "external crate `{to}` may only be used by {allowed:?}"
        ));
    }
    if lookup(FORBIDDEN_EXTERNAL, from).is_some_and(|forbidden| forbidden.contains(&to)) {
        report(format!("must not depend on external crate `{to}`"));
    }
}

fn check_unsafe(package: &Package, report: &mut impl FnMut(String)) {
    if UNSAFE_ALLOWED.contains(&package.name.as_str()) {
        return;
    }
    for root in &package.roots_without_forbid_unsafe {
        report(format!(
            "crate root `{root}` must contain `#![forbid(unsafe_code)]`"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, deps: &[(&str, DepKind)]) -> Package {
        Package {
            name: name.into(),
            dependencies: deps
                .iter()
                .map(|(n, kind)| Dependency {
                    name: (*n).into(),
                    kind: *kind,
                })
                .collect(),
            roots_without_forbid_unsafe: Vec::new(),
        }
    }

    fn normal(name: &str, deps: &[&str]) -> Package {
        let deps: Vec<_> = deps.iter().map(|d| (*d, DepKind::Normal)).collect();
        pkg(name, &deps)
    }

    #[test]
    fn downward_dependencies_pass() {
        let packages = [
            normal(
                "mitmora-proxy",
                &["mitmora-model", "mitmora-proto", "tokio"],
            ),
            normal("mitmora-cli", &["mitmora-runtime", "anyhow"]),
            normal("xtask", &["mitmora-model", "anyhow"]),
        ];
        assert_eq!(check(&packages), Vec::new());
    }

    #[test]
    fn reverse_dependency_is_rejected() {
        let violations = check(&[normal("mitmora-model", &["mitmora-proxy"])]);
        assert_eq!(violations.len(), 1);
        assert!(
            violations[0].message.contains("strictly lower layer"),
            "{violations:?}"
        );
    }

    #[test]
    fn same_layer_dependency_is_rejected() {
        let violations = check(&[normal("mitmora-proto", &["mitmora-tls"])]);
        assert_eq!(violations.len(), 1);
    }

    #[test]
    fn upward_dev_dependency_is_rejected() {
        let violations = check(&[pkg("mitmora-proto", &[("mitmora-proxy", DepKind::Dev)])]);
        assert_eq!(violations.len(), 1);
    }

    #[test]
    fn platform_may_not_depend_on_any_mitmora_crate() {
        let violations = check(&[normal("mitmora-platform", &["mitmora-model"])]);
        assert_eq!(violations.len(), 1);
    }

    #[test]
    fn ui_may_not_reach_into_engine_crates() {
        let violations = check(&[normal("mitmora-ui", &["mitmora-runtime", "mitmora-proxy"])]);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("mitmora-proxy"));
    }

    #[test]
    fn nothing_may_depend_on_xtask() {
        assert_eq!(check(&[normal("mitmora-cli", &["xtask"])]).len(), 1);
    }

    #[test]
    fn confined_external_crates_are_rejected_elsewhere() {
        let packages = [
            normal("mitmora-proxy", &["mitmproxy", "anyhow"]),
            normal("mitmora-runtime", &["windows-sys"]),
            normal("mitmora-mcp", &["mitmora-runtime", "egui"]),
        ];
        assert_eq!(check(&packages).len(), 4);
    }

    #[test]
    fn confined_external_crates_are_allowed_where_listed() {
        let packages = [
            normal("mitmora-capture", &["mitmora-model", "mitmproxy"]),
            normal("mitmora-platform", &["windows-sys", "winreg"]),
            normal("mitmora-ui", &["mitmora-runtime", "eframe", "egui"]),
            normal("mitmora-mcp", &["mitmora-runtime", "rmcp"]),
            normal("mitmora-desktop", &["mitmora-ui", "anyhow"]),
        ];
        assert_eq!(check(&packages), Vec::new());
    }

    #[test]
    fn dev_dependencies_on_confined_crates_are_allowed() {
        assert_eq!(
            check(&[pkg("mitmora-proto", &[("anyhow", DepKind::Dev)])]),
            Vec::new()
        );
    }

    #[test]
    fn model_must_not_depend_on_tokio() {
        assert_eq!(check(&[normal("mitmora-model", &["tokio"])]).len(), 1);
    }

    #[test]
    fn unknown_package_is_rejected() {
        let violations = check(&[normal("mitmora-new", &[])]);
        assert!(violations[0].message.contains("layer table"));
    }

    #[test]
    fn missing_forbid_unsafe_is_rejected_except_for_platform_and_capture() {
        let mut proto = normal("mitmora-proto", &[]);
        proto.roots_without_forbid_unsafe = vec!["src/lib.rs".into()];
        let mut platform = normal("mitmora-platform", &[]);
        platform.roots_without_forbid_unsafe = vec!["src/lib.rs".into()];
        let violations = check(&[proto, platform]);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].package, "mitmora-proto");
    }
}
