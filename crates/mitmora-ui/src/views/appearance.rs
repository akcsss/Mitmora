//! Settings → Appearance: theme and interface language pickers, including themes and
//! language packs contributed by resource plugins (FR-UI-002, FR-UI-003, FR-PLUG-011).

use egui::Ui;

use crate::model::{AppViewModel, KeymapChoice, ThemeChoice};
use crate::theme::{DesignTokens, ThemePreference};
use crate::views::plugin_list::localized_plugin_name_by_id;
use crate::views::widgets::{
    card_header, pill_badge, row_divider, section_card, subtle_button, title_block, two_col_row,
};

/// Width of the "in use" badge / "use" button column.
const PICK_WIDTH: f32 = 96.0;

/// One picker row: what it shows and whether it is the current choice.
struct Choice {
    title: String,
    desc: String,
    selected: bool,
}

/// Renders the theme and language cards.
pub(crate) fn show_appearance_cards(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let current = vm.theme_choice();
    let theme_choices: Vec<(ThemeChoice, Choice)> = vm
        .theme_choices()
        .into_iter()
        .map(|choice| {
            let (title, desc) = theme_text(vm, &choice);
            let selected = choice == current;
            (
                choice,
                Choice {
                    title,
                    desc,
                    selected,
                },
            )
        })
        .collect();
    let picked = choice_card(
        ui,
        vm,
        ("appearance-theme", "appearance-theme-desc"),
        &theme_choices,
        tokens,
    );
    if let Some(choice) = picked {
        vm.set_theme_choice(choice);
    }
    ui.add_space(tokens.spacing_md);

    let active = vm.i18n.language_code().to_owned();
    let languages: Vec<(String, Choice)> = vm
        .i18n
        .languages()
        .into_iter()
        .map(|lang| {
            let source = if lang.builtin {
                "appearance-builtin"
            } else {
                "appearance-from-plugin"
            };
            let choice = Choice {
                desc: format!("{} · {}", lang.code, vm.i18n.t(source)),
                selected: lang.code == active,
                title: lang.name,
            };
            (lang.code, choice)
        })
        .collect();
    let picked = choice_card(
        ui,
        vm,
        ("appearance-language", "appearance-language-desc"),
        &languages,
        tokens,
    );
    if let Some(code) = picked {
        vm.i18n.set_language(&code);
        vm.refresh_plugin_contributions();
        vm.toasts.clear();
        vm.system.notice = None;
    }
    ui.add_space(tokens.spacing_md);

    let current_keymap = vm.keymap_choice();
    let keymaps: Vec<(KeymapChoice, Choice)> = vm
        .keymap_choices()
        .into_iter()
        .map(|choice| {
            let (title, desc) = match &choice {
                KeymapChoice::Builtin => (
                    vm.i18n.t("appearance-keymap-default"),
                    vm.i18n.t("appearance-builtin"),
                ),
                KeymapChoice::Plugin(key) => {
                    let km = vm.plugin_keymaps.iter().find(|k| &k.key == key);
                    let name = km.map_or_else(|| key.clone(), |k| k.name.clone());
                    let plugin = km.map_or_else(String::new, |k| {
                        vm.plugin(&k.plugin).map_or_else(
                            || k.plugin.to_string(),
                            |p| localized_plugin_name_by_id(p.id.as_str(), &p.name, &vm.i18n),
                        )
                    });
                    let count = km.map_or(0, |k| k.keymap.bindings.len());
                    let desc = format!(
                        "{} · {plugin} ({count})",
                        vm.i18n.t("appearance-from-plugin")
                    );
                    (name, desc)
                }
            };
            let selected = choice == current_keymap;
            (
                choice,
                Choice {
                    title,
                    desc,
                    selected,
                },
            )
        })
        .collect();
    let picked = choice_card(
        ui,
        vm,
        ("appearance-keymap", "appearance-keymap-desc"),
        &keymaps,
        tokens,
    );
    if let Some(choice) = picked {
        vm.set_keymap_choice(choice);
    }
    ui.add_space(tokens.spacing_md);
}

fn theme_text(vm: &AppViewModel, choice: &ThemeChoice) -> (String, String) {
    match choice {
        ThemeChoice::Builtin(pref) => {
            let key = match pref {
                ThemePreference::System => "toolbar-theme-system",
                ThemePreference::Light => "toolbar-theme-light",
                ThemePreference::Dark => "toolbar-theme-dark",
            };
            (vm.i18n.t(key), vm.i18n.t("appearance-builtin"))
        }
        ThemeChoice::Plugin(key) => {
            let theme = vm.plugin_themes.iter().find(|t| &t.key == key);
            let name = theme.map_or_else(|| key.clone(), |t| t.name.clone());
            let plugin = theme.map_or_else(String::new, |t| {
                vm.plugin(&t.plugin).map_or_else(
                    || t.plugin.to_string(),
                    |p| localized_plugin_name_by_id(p.id.as_str(), &p.name, &vm.i18n),
                )
            });
            let desc = format!("{} · {plugin}", vm.i18n.t("appearance-from-plugin"));
            (name, desc)
        }
    }
}

/// A card of mutually exclusive choices; returns the value of the row the user picked.
fn choice_card<T: Clone>(
    ui: &mut Ui,
    vm: &AppViewModel,
    (title_key, desc_key): (&str, &str),
    rows: &[(T, Choice)],
    tokens: &DesignTokens,
) -> Option<T> {
    let mut picked = None;
    let current = vm.i18n.t("appearance-current");
    let use_label = vm.i18n.t("appearance-use");
    section_card(ui, tokens, |ui| {
        card_header(
            ui,
            &vm.i18n.t(title_key),
            Some(&vm.i18n.t(desc_key)),
            tokens,
        );
        for (idx, (value, row)) in rows.iter().enumerate() {
            if idx > 0 {
                row_divider(ui, tokens);
            } else {
                ui.add_space(4.0);
            }
            let clicked = two_col_row(
                ui,
                PICK_WIDTH,
                |ui| title_block(ui, &row.title, None, &row.desc, tokens),
                |ui| {
                    if row.selected {
                        pill_badge(ui, &current, tokens.accent, tokens.soft_tint(tokens.accent));
                        false
                    } else {
                        subtle_button(ui, &use_label, false, tokens).clicked()
                    }
                },
            );
            if clicked {
                picked = Some(value.clone());
            }
        }
    });
    picked
}
