//! Fluent internationalization: the built-in languages and external language packs.
//!
//! The catalogue holds one Fluent bundle per language. The two built-in languages
//! (`zh-CN`, `en`) are always present; resource plugins can add further languages (such as
//! `ja`) or override messages of an existing one. Lookups fall back from the active language
//! to English and finally to the message key itself, so a partial language pack never shows
//! blank text.

use fluent_bundle::{FluentArgs, FluentBundle, FluentResource, FluentValue};
use unic_langid::LanguageIdentifier;

/// Built-in Simplified Chinese Fluent source.
const ZH_CN_FTL: &str = include_str!("../assets/locales/zh-CN.ftl");
/// Built-in English Fluent source.
const EN_FTL: &str = include_str!("../assets/locales/en.ftl");

/// Supported built-in locale codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    /// Simplified Chinese (`zh-CN`, default).
    #[default]
    ZhCn,
    /// English (`en`).
    En,
}

impl Locale {
    /// BCP 47 tag.
    pub fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::En => "en",
        }
    }

    /// Native display name.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::ZhCn => "简体中文",
            Self::En => "English",
        }
    }

    /// Toggles between Simplified Chinese and English.
    pub fn toggle(self) -> Self {
        match self {
            Self::ZhCn => Self::En,
            Self::En => Self::ZhCn,
        }
    }

    fn ftl(self) -> &'static str {
        match self {
            Self::ZhCn => ZH_CN_FTL,
            Self::En => EN_FTL,
        }
    }
}

/// One selectable interface language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageInfo {
    /// BCP 47 tag such as `zh-CN`, `en` or `ja`.
    pub code: String,
    /// Native display name such as `日本語`.
    pub name: String,
    /// Whether the language ships with Mitmora (otherwise it comes from a plugin).
    pub builtin: bool,
}

/// One language: its metadata and Fluent bundle.
struct Pack {
    info: LanguageInfo,
    builtin: Option<Locale>,
    bundle: FluentBundle<FluentResource>,
}

/// Fluent-backed localization catalogue with runtime language switching and plugin packs.
pub struct I18n {
    /// Index into `packs` of the active language.
    current: usize,
    /// Built-in languages first (`zh-CN`, `en`), then plugin languages in load order.
    packs: Vec<Pack>,
}

impl std::fmt::Debug for I18n {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("I18n")
            .field("current", &self.language_code())
            .finish()
    }
}

impl Default for I18n {
    fn default() -> Self {
        Self::new(Locale::ZhCn)
    }
}

impl I18n {
    /// Loads the built-in `zh-CN` and `en` Fluent language packs.
    pub fn new(initial: Locale) -> Self {
        let mut i18n = Self {
            current: 0,
            packs: builtin_packs(),
        };
        i18n.set_locale(initial);
        i18n
    }

    /// Built-in locale in effect: the active language, or for a plugin language the
    /// built-in language its missing messages fall back to (English).
    pub fn locale(&self) -> Locale {
        self.packs
            .get(self.current)
            .and_then(|pack| pack.builtin)
            .unwrap_or(Locale::En)
    }

    /// Switches to a built-in locale at runtime.
    pub fn set_locale(&mut self, locale: Locale) {
        if let Some(idx) = self.packs.iter().position(|p| p.builtin == Some(locale)) {
            self.current = idx;
        }
    }

    /// BCP 47 tag of the active language.
    pub fn language_code(&self) -> &str {
        self.packs
            .get(self.current)
            .map_or(Locale::default().code(), |pack| &pack.info.code)
    }

    /// Native display name of the active language.
    pub fn language_name(&self) -> &str {
        self.packs
            .get(self.current)
            .map_or(Locale::default().display_name(), |pack| &pack.info.name)
    }

    /// Every selectable language: built-ins first, then plugin languages.
    pub fn languages(&self) -> Vec<LanguageInfo> {
        self.packs.iter().map(|pack| pack.info.clone()).collect()
    }

    /// Activates the language tagged `code` (case-insensitive). Returns `false` when no such
    /// language is loaded.
    pub fn set_language(&mut self, code: &str) -> bool {
        match self.position(code) {
            Some(idx) => {
                self.current = idx;
                true
            }
            None => false,
        }
    }

    /// Switches to the next language in [`Self::languages`] order, wrapping around.
    pub fn cycle_language(&mut self) {
        if !self.packs.is_empty() {
            self.current = (self.current + 1) % self.packs.len();
        }
    }

    /// Allows a language-pack plugin to override messages for `locale`.
    pub fn add_override(&mut self, locale: Locale, ftl: &str) {
        if let Some(pack) = self.packs.iter_mut().find(|p| p.builtin == Some(locale)) {
            add_resource(&mut pack.bundle, ftl, true);
        }
    }

    /// Adds a plugin language pack.
    ///
    /// A pack for an already loaded language overrides that language's messages; a pack for
    /// a new language makes it selectable. Messages it does not cover fall back to English.
    pub fn add_language_pack(&mut self, code: &str, name: &str, ftl: &str) {
        let code = code.trim();
        if code.is_empty() {
            return;
        }
        if let Some(idx) = self.position(code) {
            if let Some(pack) = self.packs.get_mut(idx) {
                add_resource(&mut pack.bundle, ftl, true);
            }
            return;
        }
        let mut bundle = new_bundle(code);
        add_resource(&mut bundle, ftl, false);
        let name = if name.trim().is_empty() {
            code
        } else {
            name.trim()
        };
        self.packs.push(Pack {
            info: LanguageInfo {
                code: code.to_owned(),
                name: name.to_owned(),
                builtin: false,
            },
            builtin: None,
            bundle,
        });
    }

    /// Drops every plugin language and override, keeping the active language when it is
    /// built in and otherwise falling back to the default locale.
    pub fn clear_language_packs(&mut self) {
        let keep = self.packs.get(self.current).and_then(|pack| pack.builtin);
        self.packs = builtin_packs();
        self.current = 0;
        self.set_locale(keep.unwrap_or_default());
    }

    /// Looks up the localized string for `key`, falling back to English, then `key` itself.
    pub fn t(&self, key: &str) -> String {
        self.t_with(key, &[])
    }

    /// The message `key` in the active language alone, without falling back to English.
    pub(crate) fn message(&self, key: &str) -> Option<String> {
        lookup(&self.packs.get(self.current)?.bundle, key, None)
    }

    /// Like [`I18n::t`], passing numeric Fluent arguments (e.g. `{ $count }`).
    pub fn t_with(&self, key: &str, args: &[(&str, i64)]) -> String {
        self.translate(
            key,
            args.iter()
                .map(|&(name, value)| (name, FluentValue::from(value))),
        )
    }

    /// Like [`I18n::t`], passing text Fluent arguments (e.g. `{ $version }`).
    pub fn t_text(&self, key: &str, args: &[(&str, &str)]) -> String {
        self.translate(
            key,
            args.iter()
                .map(|&(name, value)| (name, FluentValue::from(value))),
        )
    }

    fn translate<'a>(
        &self,
        key: &str,
        args: impl ExactSizeIterator<Item = (&'a str, FluentValue<'a>)>,
    ) -> String {
        let args = (args.len() > 0).then(|| {
            let mut fluent = FluentArgs::new();
            for (name, value) in args {
                fluent.set(name, value);
            }
            fluent
        });
        if let Some(value) = self
            .packs
            .get(self.current)
            .and_then(|p| lookup(&p.bundle, key, args.as_ref()))
        {
            return value;
        }
        self.packs
            .iter()
            .find(|pack| pack.builtin == Some(Locale::En))
            .and_then(|pack| lookup(&pack.bundle, key, args.as_ref()))
            .unwrap_or_else(|| key.to_owned())
    }

    fn position(&self, code: &str) -> Option<usize> {
        let code = code.trim();
        self.packs
            .iter()
            .position(|pack| pack.info.code.eq_ignore_ascii_case(code))
    }
}

fn builtin_packs() -> Vec<Pack> {
    [Locale::ZhCn, Locale::En]
        .into_iter()
        .map(|locale| {
            let mut bundle = new_bundle(locale.code());
            add_resource(&mut bundle, locale.ftl(), false);
            Pack {
                info: LanguageInfo {
                    code: locale.code().to_owned(),
                    name: locale.display_name().to_owned(),
                    builtin: true,
                },
                builtin: Some(locale),
                bundle,
            }
        })
        .collect()
}

/// Reads the message `key` from the source of a language pack that is not loaded.
pub(crate) fn read_message(ftl: &str, key: &str) -> Option<String> {
    let mut bundle = new_bundle("");
    add_resource(&mut bundle, ftl, false);
    lookup(&bundle, key, None)
}

fn lookup(
    bundle: &FluentBundle<FluentResource>,
    key: &str,
    args: Option<&FluentArgs<'_>>,
) -> Option<String> {
    let message = bundle.get_message(key)?;
    let pattern = message.value()?;
    let mut errors = Vec::new();
    let value = bundle.format_pattern(pattern, args, &mut errors);
    Some(value.into_owned())
}

fn new_bundle(code: &str) -> FluentBundle<FluentResource> {
    let lang_id: LanguageIdentifier = code.parse().unwrap_or_default();
    let mut bundle = FluentBundle::new(vec![lang_id]);
    bundle.set_use_isolating(false);
    bundle
}

/// Adds `ftl` to `bundle`, keeping the valid entries of a partially malformed resource.
fn add_resource(bundle: &mut FluentBundle<FluentResource>, ftl: &str, overriding: bool) {
    let resource = match FluentResource::try_new(ftl.to_owned()) {
        Ok(res) => res,
        Err((res, errors)) => {
            tracing::warn!(errors = errors.len(), "language pack has syntax errors");
            res
        }
    };
    if overriding {
        bundle.add_resource_overriding(resource);
    } else if bundle.add_resource(resource).is_err() {
        tracing::warn!("language pack repeats message ids; keeping the first definitions");
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn keys(ftl: &str) -> BTreeSet<&str> {
        ftl.lines()
            .filter(|line| line.chars().next().is_some_and(|c| c.is_ascii_alphabetic()))
            .filter_map(|line| line.split_once('=').map(|(key, _)| key.trim()))
            .collect()
    }

    fn message_variables(ftl: &str) -> std::collections::BTreeMap<&str, BTreeSet<&str>> {
        let mut out: std::collections::BTreeMap<&str, BTreeSet<&str>> =
            std::collections::BTreeMap::new();
        let mut current: Option<&str> = None;
        for line in ftl.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            if line.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && let Some((key, _)) = line.split_once('=')
            {
                current = Some(key.trim());
                out.entry(key.trim()).or_default();
            }
            if let Some(key) = current {
                let vars = out.entry(key).or_default();
                let mut rest = line;
                while let Some(pos) = rest.find('$') {
                    rest = &rest[pos + 1..];
                    if rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                        let end = rest
                            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                            .unwrap_or(rest.len());
                        if end > 0 {
                            vars.insert(&rest[..end]);
                        }
                        rest = &rest[end..];
                    }
                }
            }
        }
        out
    }

    #[test]
    fn resolves_zh_cn_and_en_and_supports_plugin_overrides() {
        let mut i18n = I18n::new(Locale::ZhCn);
        assert_eq!(i18n.t("toolbar-clear"), "清空全部");
        i18n.set_locale(Locale::En);
        assert_eq!(i18n.t("toolbar-clear"), "Clear all");
        assert_ne!(i18n.t("har-busy"), "har-busy");
        i18n.add_override(Locale::En, "toolbar-clear = Wipe All\n");
        assert_eq!(i18n.t("toolbar-clear"), "Wipe All");
    }

    #[test]
    fn builtin_language_packs_parse_cleanly_with_matching_variables() {
        for (code, ftl) in [("zh-CN", ZH_CN_FTL), ("en", EN_FTL)] {
            let resource = match FluentResource::try_new(ftl.to_owned()) {
                Ok(res) => res,
                Err((_, errors)) => panic!("{code} FTL has syntax errors: {errors:?}"),
            };
            let mut bundle = new_bundle(code);
            if let Err(errors) = bundle.add_resource(resource) {
                panic!("{code} FTL has duplicate message ids: {errors:?}");
            }
            for key in keys(ftl) {
                assert!(
                    bundle.get_message(key).is_some(),
                    "{code} FTL failed to register message `{key}`"
                );
            }
        }
        let zh_vars = message_variables(ZH_CN_FTL);
        let en_vars = message_variables(EN_FTL);
        for (key, zh) in &zh_vars {
            let en = en_vars.get(key);
            assert_eq!(
                Some(zh),
                en,
                "placeholder variables mismatch for key `{key}`: zh-CN={zh:?}, en={en:?}"
            );
        }
    }

    #[test]
    fn builtin_language_packs_define_the_same_keys() {
        let zh = keys(ZH_CN_FTL);
        let en = keys(EN_FTL);
        let only_zh: Vec<_> = zh.difference(&en).collect();
        let only_en: Vec<_> = en.difference(&zh).collect();
        assert!(only_zh.is_empty(), "missing in en.ftl: {only_zh:?}");
        assert!(only_en.is_empty(), "missing in zh-CN.ftl: {only_en:?}");
    }

    #[test]
    fn every_static_i18n_call_exists_in_builtin_locales() {
        fn visit(dir: &std::path::Path, missing: &mut Vec<String>, defined: &BTreeSet<&str>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    visit(&path, missing, defined);
                } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
                    && let Ok(src) = std::fs::read_to_string(&path)
                {
                    let code = src.split("#[cfg(test)]").next().unwrap_or(&src);
                    for needle in [".t(\"", ".t_with(\"", ".t_text(\""] {
                        let mut rest = code;
                        while let Some(pos) = rest.find(needle) {
                            rest = &rest[pos + needle.len()..];
                            if let Some(end) = rest.find('"') {
                                let key = &rest[..end];
                                if !key.is_empty()
                                    && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                                    && !defined.contains(key)
                                {
                                    missing.push(format!("{}: {key}", path.display()));
                                }
                            }
                        }
                    }
                }
            }
        }
        let defined = keys(EN_FTL);
        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut missing = Vec::new();
        visit(&src_dir, &mut missing, &defined);
        assert!(
            missing.is_empty(),
            "i18n keys referenced in UI source but missing from en.ftl: {missing:?}"
        );
    }

    #[test]
    fn plugin_language_is_selectable_and_falls_back_to_english() {
        let mut i18n = I18n::new(Locale::ZhCn);
        i18n.add_language_pack("ja", "日本語", "toolbar-clear = クリア\n");
        assert_eq!(i18n.languages().len(), 3);
        assert!(i18n.set_language("JA"));
        assert_eq!(i18n.language_name(), "日本語");
        assert_eq!(i18n.t("toolbar-clear"), "クリア");
        assert_eq!(i18n.t("nav-flows"), I18n::new(Locale::En).t("nav-flows"));
        assert_eq!(i18n.locale(), Locale::En);
        assert!(!i18n.set_language("fr"));
    }

    #[test]
    fn plugin_pack_for_builtin_language_overrides_and_clears() {
        let mut i18n = I18n::new(Locale::ZhCn);
        i18n.add_language_pack("zh-cn", "", "toolbar-clear = 全部清除\n");
        assert_eq!(i18n.languages().len(), 2);
        assert_eq!(i18n.t("toolbar-clear"), "全部清除");
        i18n.add_language_pack("ja", "", "toolbar-clear = クリア\n");
        i18n.set_language("ja");
        assert_eq!(i18n.language_name(), "ja");
        i18n.clear_language_packs();
        assert_eq!(i18n.locale(), Locale::ZhCn);
        assert_eq!(i18n.t("toolbar-clear"), "清空全部");
        assert_eq!(i18n.languages().len(), 2);
    }

    #[test]
    fn cycling_languages_visits_every_pack_and_wraps() {
        let mut i18n = I18n::new(Locale::ZhCn);
        i18n.add_language_pack("ja", "日本語", "");
        i18n.cycle_language();
        assert_eq!(i18n.language_code(), "en");
        i18n.cycle_language();
        assert_eq!(i18n.language_code(), "ja");
        i18n.cycle_language();
        assert_eq!(i18n.language_code(), "zh-CN");
    }
}
