//! What plugins are called in the language of the interface.
//!
//! Mitmora translates the plugins it knows. Others may bring translations: in their language
//! files, as the messages `plugin-name-<id>` and `plugin-desc-<id>` with dashes for the dots of
//! the id, and in the index of a repository for those that are not installed. They need not, and
//! may do so for some languages or the name only; whatever is missing appears as its author wrote
//! it, not in a third language.

use mitmora_runtime::{LoadedLocale, PluginId, Translation, Translations};

use crate::i18n::{I18n, read_message};

/// The name of a loaded plugin whose author calls it `original`.
pub(crate) fn plugin_name(i18n: &I18n, id: &PluginId, original: &str) -> String {
    localized(i18n, id, "name", original)
}

/// The description of a loaded plugin whose author describes it as `original`.
pub(crate) fn plugin_description(i18n: &I18n, id: &PluginId, original: &str) -> String {
    localized(i18n, id, "desc", original)
}

/// Like [`plugin_name`], for a plugin offered together with `translations`.
pub(crate) fn offered_name(
    i18n: &I18n,
    id: &PluginId,
    translations: &Translations,
    original: &str,
) -> String {
    match translations.name(i18n.language_code()) {
        Some(name) => name.to_owned(),
        None => plugin_name(i18n, id, original),
    }
}

/// Like [`plugin_description`], for a plugin offered together with `translations`.
pub(crate) fn offered_description(
    i18n: &I18n,
    id: &PluginId,
    translations: &Translations,
    original: &str,
) -> String {
    match translations.description(i18n.language_code()) {
        Some(description) => description.to_owned(),
        None => plugin_description(i18n, id, original),
    }
}

/// The translations the language files of a package contain for its plugin.
pub(crate) fn package_translations(locales: &[LoadedLocale]) -> Translations {
    let translation = |locale: &LoadedLocale| Translation {
        name: read_message(&locale.ftl, &message_id("name", &locale.plugin)),
        description: read_message(&locale.ftl, &message_id("desc", &locale.plugin)),
    };
    locales
        .iter()
        .map(|locale| (locale.decl.code.clone(), translation(locale)))
        .collect()
}

fn localized(i18n: &I18n, id: &PluginId, field: &str, original: &str) -> String {
    if let Some(plugin) = known_plugin(id) {
        return i18n.t(&format!("plugin-{plugin}-{field}"));
    }
    i18n.message(&message_id(field, id))
        .unwrap_or_else(|| original.to_owned())
}

fn message_id(field: &str, id: &PluginId) -> String {
    format!("plugin-{field}-{}", id.as_str().replace('.', "-"))
}

/// The part of the message ids for a plugin that Mitmora itself translates.
fn known_plugin(id: &PluginId) -> Option<&'static str> {
    Some(match id.as_str() {
        "mitmora.onboarding" => "builtin-onboarding",
        "mitmora.rules" => "builtin-rules",
        "mitmora.intercept" => "builtin-intercept",
        "mitmora.mcp" => "builtin-mcp",
        "com.mitmora.token-decoder" => "official-token-decoder",
        "com.mitmora.flow-compare" => "official-flow-compare",
        "com.mitmora.graphql" => "official-graphql",
        "com.mitmora.redact-export" => "official-redact-export",
        "com.mitmora.sse-viewer" => "official-sse-viewer",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Locale;

    fn locale(code: &str, ftl: &str) -> LoadedLocale {
        LoadedLocale {
            plugin: "org.example.tea-timer".parse().unwrap(),
            decl: serde_json::from_value(serde_json::json!({
                "code": code, "resource": format!("locales/{code}.ftl"),
            }))
            .unwrap(),
            ftl: ftl.to_owned(),
        }
    }

    #[test]
    fn texts_are_in_the_active_language_or_as_the_author_wrote_them() {
        let id: PluginId = "org.example.tea-timer".parse().unwrap();
        let packs = [
            locale("en", "plugin-name-org-example-tea-timer = Tea Timer\n"),
            locale(
                "zh-CN",
                "plugin-name-org-example-tea-timer = 泡茶计时\n\
                 plugin-desc-org-example-tea-timer = 三分钟\n    后提醒\n",
            ),
            locale("de", "unrelated = Tee\nplugin-name-org-example = Falsch\n"),
        ];
        let translations = package_translations(&packs);
        let mut i18n = I18n::new(Locale::En);
        i18n.add_language_pack("ja", "日本語", "nav-flows = 通信\n");
        i18n.add_language_pack("de", "Deutsch", "nav-flows = Verkehr\n");

        for (language, name, description) in [
            ("zh-CN", "泡茶计时", "三分钟\n后提醒"),
            // The name only.
            ("en", "Tea Timer", "Das Original"),
            // A language file without the messages, and no language file at all.
            ("de", "Teeuhr", "Das Original"),
            ("ja", "Teeuhr", "Das Original"),
        ] {
            assert!(i18n.set_language(language));
            assert_eq!(offered_name(&i18n, &id, &translations, "Teeuhr"), name);
            assert_eq!(
                offered_description(&i18n, &id, &translations, "Das Original"),
                description
            );
            let none = Translations::default();
            assert_eq!(offered_name(&i18n, &id, &none, "Teeuhr"), "Teeuhr");
        }

        // Once installed, its language files answer the same.
        for pack in &packs {
            i18n.add_language_pack(&pack.decl.code, "", &pack.ftl);
        }
        for (language, name) in [("zh-CN", "泡茶计时"), ("en", "Tea Timer"), ("ja", "Teeuhr")] {
            assert!(i18n.set_language(language));
            assert_eq!(plugin_name(&i18n, &id, "Teeuhr"), name);
        }
    }

    #[test]
    fn plugins_mitmora_knows_are_translated_without_their_help() {
        let id: PluginId = "com.mitmora.graphql".parse().unwrap();
        for locale in [Locale::En, Locale::ZhCn] {
            let i18n = I18n::new(locale);
            let none = Translations::default();
            assert_eq!(
                offered_name(&i18n, &id, &none, "original"),
                i18n.t("plugin-official-graphql-name")
            );
        }
        for id in ["mitmora.mcp", "com.mitmora.sse-viewer"] {
            let known = known_plugin(&id.parse().unwrap()).unwrap();
            for field in ["name", "desc"] {
                let message = format!("plugin-{known}-{field}");
                assert!(I18n::new(Locale::En).message(&message).is_some());
            }
        }
    }
}
