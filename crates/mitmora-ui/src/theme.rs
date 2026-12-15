//! Design tokens, the built-in light and dark themes and `egui` style application
//! (ADR-0009, FR-UI-003, FR-UI-006, FR-PLUG-011).

use egui::{Color32, CornerRadius, FontId, Margin, Stroke, Style, TextStyle, Visuals};
use mitmora_runtime::ContentTokenKind;
use serde::Deserialize;

/// User theme preference (FR-UI-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemePreference {
    /// Follow the operating system's dark/light setting.
    #[default]
    System,
    /// Force light theme.
    Light,
    /// Force dark theme.
    Dark,
}

impl ThemePreference {
    /// Cycles System -> Light -> Dark -> System.
    pub fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }
}

/// Raw theme token JSON deserialized from theme plugins.
#[derive(Debug, Clone, Deserialize)]
struct ThemeJson {
    id: String,
    name: String,
    dark: bool,
    bg_canvas: String,
    bg_surface: String,
    bg_elevated: String,
    bg_selected: String,
    bg_hover: String,
    border: String,
    #[serde(default)]
    border_strong: Option<String>,
    text_primary: String,
    text_muted: String,
    accent: String,
    #[serde(default, alias = "text_on_accent")]
    on_accent: Option<String>,
    #[serde(default, alias = "switch_off")]
    track_off: Option<String>,
    status_2xx: String,
    status_3xx: String,
    status_4xx: String,
    status_5xx: String,
    warning_bg: String,
    warning_fg: String,
    error_bg: String,
    error_fg: String,
    tok_key: String,
    tok_string: String,
    tok_number: String,
    tok_keyword: String,
    tok_comment: String,
    tok_tag: String,
    radius_sm: f32,
    radius_md: f32,
    #[serde(default)]
    radius_lg: Option<f32>,
    spacing_sm: f32,
    spacing_md: f32,
    #[serde(default)]
    spacing_lg: Option<f32>,
    font_body: f32,
    font_mono: f32,
}

/// Resolved design tokens consumed by every UI view (no hard-coded colours in views).
#[derive(Debug, Clone, PartialEq)]
pub struct DesignTokens {
    /// Theme identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Whether this is a dark palette.
    pub dark: bool,
    /// Window canvas background.
    pub bg_canvas: Color32,
    /// Primary panel/table surface background.
    pub bg_surface: Color32,
    /// Raised toolbar/card background.
    pub bg_elevated: Color32,
    /// Selected row/tab background.
    pub bg_selected: Color32,
    /// Hovered item background.
    pub bg_hover: Color32,
    /// Divider / border stroke colour.
    pub border: Color32,
    /// Stronger border used for focused inputs and hovered controls.
    pub border_strong: Color32,
    /// Primary text colour.
    pub text_primary: Color32,
    /// Secondary / muted text colour.
    pub text_muted: Color32,
    /// Brand accent colour.
    pub accent: Color32,
    /// Text/icon colour drawn on top of an accent fill.
    pub on_accent: Color32,
    /// Track colour of a toggle switch in the "off" state.
    pub track_off: Color32,
    /// 2xx HTTP status colour.
    pub status_2xx: Color32,
    /// 3xx HTTP status colour.
    pub status_3xx: Color32,
    /// 4xx HTTP status colour.
    pub status_4xx: Color32,
    /// 5xx HTTP status colour.
    pub status_5xx: Color32,
    /// Warning banner fill.
    pub warning_bg: Color32,
    /// Warning banner text.
    pub warning_fg: Color32,
    /// Error banner fill.
    pub error_bg: Color32,
    /// Error banner text.
    pub error_fg: Color32,
    /// Syntax highlight: key.
    pub tok_key: Color32,
    /// Syntax highlight: string.
    pub tok_string: Color32,
    /// Syntax highlight: number.
    pub tok_number: Color32,
    /// Syntax highlight: keyword/bool.
    pub tok_keyword: Color32,
    /// Syntax highlight: comment/null.
    pub tok_comment: Color32,
    /// Syntax highlight: tag/header.
    pub tok_tag: Color32,
    /// Small corner radius.
    pub radius_sm: f32,
    /// Medium corner radius.
    pub radius_md: f32,
    /// Large corner radius (page-level cards).
    pub radius_lg: f32,
    /// Compact spacing unit.
    pub spacing_sm: f32,
    /// Standard spacing unit.
    pub spacing_md: f32,
    /// Generous spacing unit (card padding, page gutters).
    pub spacing_lg: f32,
    /// Default proportional font size.
    pub font_body: f32,
    /// Default monospace font size.
    pub font_mono: f32,
}

/// Corner radii a theme may set, in points.
const RADIUS: std::ops::RangeInclusive<f32> = 0.0..=24.0;
/// Spacing units a theme may set, in points.
const SPACING: std::ops::RangeInclusive<f32> = 0.0..=48.0;
/// Font sizes a theme may set, in points.
const FONT: std::ops::RangeInclusive<f32> = 8.0..=32.0;

/// A size token from a theme, or `fallback` when it is not a finite number in `range`: a
/// negative spacing or a zero font size from a plugin would break layout.
fn sized(name: &str, value: f32, range: std::ops::RangeInclusive<f32>, fallback: f32) -> f32 {
    if value.is_finite() && range.contains(&value) {
        value
    } else {
        tracing::warn!(
            token = name,
            value,
            min = range.start(),
            max = range.end(),
            "theme size out of range; using the default"
        );
        fallback
    }
}

impl DesignTokens {
    /// Parses design tokens from a theme plugin JSON payload. Size tokens outside sensible
    /// ranges fall back to defaults.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        let raw: ThemeJson = serde_json::from_str(json)?;
        let border = parse_hex(&raw.border);
        let text_muted = parse_hex(&raw.text_muted);
        let optional = |value: &Option<String>, fallback: Color32| {
            value.as_deref().map_or(fallback, parse_hex)
        };
        Ok(Self {
            id: raw.id,
            name: raw.name,
            dark: raw.dark,
            bg_canvas: parse_hex(&raw.bg_canvas),
            bg_surface: parse_hex(&raw.bg_surface),
            bg_elevated: parse_hex(&raw.bg_elevated),
            bg_selected: parse_hex(&raw.bg_selected),
            bg_hover: parse_hex(&raw.bg_hover),
            border,
            border_strong: optional(&raw.border_strong, text_muted),
            text_primary: parse_hex(&raw.text_primary),
            text_muted,
            accent: parse_hex(&raw.accent),
            on_accent: optional(&raw.on_accent, Color32::WHITE),
            track_off: optional(&raw.track_off, border),
            status_2xx: parse_hex(&raw.status_2xx),
            status_3xx: parse_hex(&raw.status_3xx),
            status_4xx: parse_hex(&raw.status_4xx),
            status_5xx: parse_hex(&raw.status_5xx),
            warning_bg: parse_hex(&raw.warning_bg),
            warning_fg: parse_hex(&raw.warning_fg),
            error_bg: parse_hex(&raw.error_bg),
            error_fg: parse_hex(&raw.error_fg),
            tok_key: parse_hex(&raw.tok_key),
            tok_string: parse_hex(&raw.tok_string),
            tok_number: parse_hex(&raw.tok_number),
            tok_keyword: parse_hex(&raw.tok_keyword),
            tok_comment: parse_hex(&raw.tok_comment),
            tok_tag: parse_hex(&raw.tok_tag),
            radius_sm: sized("radius_sm", raw.radius_sm, RADIUS, 6.0),
            radius_md: sized("radius_md", raw.radius_md, RADIUS, 8.0),
            radius_lg: sized(
                "radius_lg",
                raw.radius_lg.unwrap_or(raw.radius_md + 2.0),
                RADIUS,
                10.0,
            ),
            spacing_sm: sized("spacing_sm", raw.spacing_sm, SPACING, 6.0),
            spacing_md: sized("spacing_md", raw.spacing_md, SPACING, 12.0),
            spacing_lg: sized(
                "spacing_lg",
                raw.spacing_lg.unwrap_or(raw.spacing_md * 1.5),
                SPACING,
                20.0,
            ),
            font_body: sized("font_body", raw.font_body, FONT, 13.5),
            font_mono: sized("font_mono", raw.font_mono, FONT, 12.5),
        })
    }

    /// Built-in light theme tokens.
    pub fn light() -> Self {
        Self::from_json(include_str!("../assets/themes/light.json"))
            .unwrap_or_else(|_| fallback_tokens(false))
    }

    /// Built-in dark theme tokens.
    pub fn dark() -> Self {
        Self::from_json(include_str!("../assets/themes/dark.json"))
            .unwrap_or_else(|_| fallback_tokens(true))
    }

    /// Maps an HTTP status code to its semantic theme colour.
    pub fn status_color(&self, status: Option<u16>) -> Color32 {
        match status {
            Some(200..=299) => self.status_2xx,
            Some(300..=399) => self.status_3xx,
            Some(400..=499) => self.status_4xx,
            Some(500..=599) => self.status_5xx,
            _ => self.text_muted,
        }
    }

    /// Maps an HTTP method or protocol label to `(foreground, soft_background)` pill colours.
    pub fn method_pill_colors(&self, method: &str) -> (Color32, Color32) {
        let fg = match method {
            "GET" => self.status_2xx,
            "POST" => self.status_3xx,
            "PUT" | "PATCH" => self.status_4xx,
            "DELETE" => self.status_5xx,
            "TCP" | "WS" => self.tok_keyword,
            _ => self.text_muted,
        };
        let bg = if self.dark {
            Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 34)
        } else {
            Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 24)
        };
        (fg, bg)
    }

    /// A shadow or modal backdrop of the given strength; the one place views get a
    /// translucent black from.
    pub fn shadow(&self, alpha: u8) -> Color32 {
        Color32::from_black_alpha(alpha)
    }

    /// Returns a subtle tinted background suitable for a status badge.
    pub fn soft_tint(&self, fg: Color32) -> Color32 {
        let alpha = if self.dark { 36 } else { 24 };
        Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), alpha)
    }

    /// Maps a content view syntax token to its semantic theme colour.
    pub fn token_color(&self, kind: ContentTokenKind) -> Color32 {
        match kind {
            ContentTokenKind::Plain | ContentTokenKind::Punctuation => self.text_primary,
            ContentTokenKind::Key | ContentTokenKind::Attr => self.tok_key,
            ContentTokenKind::String => self.tok_string,
            ContentTokenKind::Number | ContentTokenKind::Hex => self.tok_number,
            ContentTokenKind::Bool | ContentTokenKind::Keyword => self.tok_keyword,
            ContentTokenKind::Null | ContentTokenKind::Comment | ContentTokenKind::Offset => {
                self.tok_comment
            }
            ContentTokenKind::Tag | ContentTokenKind::Header => self.tok_tag,
            ContentTokenKind::Error => self.error_fg,
        }
    }
}

/// Applies Mitmora's design tokens to an `egui::Context` so default egui skin is never used.
pub fn apply_theme(tokens: &DesignTokens, ctx: &egui::Context) {
    let mut style = Style {
        visuals: build_visuals(tokens),
        ..Style::default()
    };
    style.spacing.item_spacing = egui::vec2(tokens.spacing_sm + 2.0, tokens.spacing_sm);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.interact_size.y = 28.0;
    style.spacing.window_margin = Margin::same(tokens.spacing_md as i8);
    style.spacing.menu_margin = Margin::same(6);
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.floating = true;
    style.interaction.selectable_labels = false;
    let body = tokens.font_body;
    for (text_style, font) in [
        (TextStyle::Body, FontId::proportional(body)),
        (TextStyle::Button, FontId::proportional(body)),
        (TextStyle::Monospace, FontId::monospace(tokens.font_mono)),
        (
            TextStyle::Small,
            FontId::proportional((body - 2.0).max(10.0)),
        ),
        (TextStyle::Heading, FontId::proportional(body + 5.0)),
    ] {
        style.text_styles.insert(text_style, font);
    }
    // Install into both egui theme slots so an OS theme switch never reveals egui's default
    // skin; which palette is active is decided by Mitmora's own `ThemePreference`.
    ctx.set_style_of(egui::Theme::Light, style.clone());
    ctx.set_style_of(egui::Theme::Dark, style);
}

/// Builds `egui` visuals from tokens: hairline borders, quiet fills, accent-only focus rings.
fn build_visuals(tokens: &DesignTokens) -> Visuals {
    let mut visuals = if tokens.dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    let hairline = Stroke::new(1.0_f32, tokens.border);
    let r_sm = CornerRadius::same(tokens.radius_sm as u8);
    visuals.panel_fill = tokens.bg_canvas;
    visuals.window_fill = tokens.bg_surface;
    visuals.extreme_bg_color = tokens.bg_canvas;
    visuals.text_edit_bg_color = Some(tokens.bg_canvas);
    visuals.code_bg_color = tokens.bg_elevated;
    visuals.faint_bg_color = tokens.bg_canvas;
    visuals.override_text_color = None;
    visuals.hyperlink_color = tokens.accent;
    visuals.selection.bg_fill = tokens.bg_selected;
    visuals.selection.stroke = Stroke::new(1.0_f32, tokens.accent);
    visuals.window_corner_radius = CornerRadius::same(tokens.radius_md as u8);
    visuals.menu_corner_radius = CornerRadius::same(tokens.radius_md as u8);
    visuals.window_stroke = hairline;
    visuals.window_shadow = egui::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(if tokens.dark { 96 } else { 28 }),
    };
    visuals.popup_shadow = visuals.window_shadow;
    visuals.warn_fg_color = tokens.warning_fg;
    visuals.error_fg_color = tokens.error_fg;

    let text = Stroke::new(1.0_f32, tokens.text_primary);
    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_fill = tokens.bg_surface;
    widgets.noninteractive.weak_bg_fill = tokens.bg_surface;
    widgets.noninteractive.bg_stroke = hairline;
    widgets.noninteractive.fg_stroke = text;
    widgets.noninteractive.corner_radius = r_sm;
    widgets.inactive.bg_fill = tokens.bg_elevated;
    widgets.inactive.weak_bg_fill = tokens.bg_elevated;
    widgets.inactive.bg_stroke = hairline;
    widgets.inactive.fg_stroke = text;
    widgets.inactive.corner_radius = r_sm;
    widgets.hovered.bg_fill = tokens.bg_hover;
    widgets.hovered.weak_bg_fill = tokens.bg_hover;
    widgets.hovered.bg_stroke = Stroke::new(1.0_f32, tokens.border_strong);
    widgets.hovered.fg_stroke = text;
    widgets.hovered.corner_radius = r_sm;
    widgets.hovered.expansion = 0.0;
    widgets.active.bg_fill = tokens.bg_selected;
    widgets.active.weak_bg_fill = tokens.bg_selected;
    widgets.active.bg_stroke = Stroke::new(1.0_f32, tokens.accent);
    widgets.active.fg_stroke = text;
    widgets.active.corner_radius = r_sm;
    widgets.active.expansion = 0.0;
    widgets.open = widgets.active;
    visuals
}

fn parse_hex(hex: &str) -> Color32 {
    let clean = hex.trim().trim_start_matches('#');
    // `is_ascii` keeps the byte slicing below on character boundaries (untrusted input).
    if clean.len() == 6
        && clean.is_ascii()
        && let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&clean[0..2], 16),
            u8::from_str_radix(&clean[2..4], 16),
            u8::from_str_radix(&clean[4..6], 16),
        )
    {
        return Color32::from_rgb(r, g, b);
    }
    Color32::GRAY
}

fn fallback_tokens(dark: bool) -> DesignTokens {
    DesignTokens {
        id: if dark { "dark" } else { "light" }.into(),
        name: "Fallback".into(),
        dark,
        bg_canvas: if dark {
            Color32::from_rgb(19, 23, 32)
        } else {
            Color32::from_rgb(247, 248, 250)
        },
        bg_surface: if dark {
            Color32::from_rgb(27, 32, 44)
        } else {
            Color32::WHITE
        },
        bg_elevated: if dark {
            Color32::from_rgb(35, 42, 58)
        } else {
            Color32::from_rgb(241, 243, 247)
        },
        bg_selected: Color32::from_rgb(37, 99, 235),
        bg_hover: Color32::from_rgb(220, 230, 245),
        border: Color32::GRAY,
        border_strong: Color32::DARK_GRAY,
        text_primary: if dark { Color32::WHITE } else { Color32::BLACK },
        text_muted: Color32::GRAY,
        accent: Color32::from_rgb(37, 99, 235),
        on_accent: Color32::WHITE,
        track_off: Color32::GRAY,
        status_2xx: Color32::GREEN,
        status_3xx: Color32::BLUE,
        status_4xx: Color32::YELLOW,
        status_5xx: Color32::RED,
        warning_bg: Color32::YELLOW,
        warning_fg: Color32::BLACK,
        error_bg: Color32::RED,
        error_fg: Color32::WHITE,
        tok_key: Color32::BLUE,
        tok_string: Color32::GREEN,
        tok_number: Color32::YELLOW,
        tok_keyword: Color32::LIGHT_BLUE,
        tok_comment: Color32::GRAY,
        tok_tag: Color32::LIGHT_BLUE,
        radius_sm: 4.0,
        radius_md: 7.0,
        radius_lg: 10.0,
        spacing_sm: 6.0,
        spacing_md: 10.0,
        spacing_lg: 16.0,
        font_body: 13.5,
        font_mono: 12.5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_light_and_dark_themes_parse() {
        let light = DesignTokens::light();
        let dark = DesignTokens::dark();
        assert!(!light.dark);
        assert!(dark.dark);
        assert_ne!(light.bg_canvas, dark.bg_canvas);
    }

    #[test]
    fn malformed_plugin_colours_fall_back_instead_of_panicking() {
        assert_eq!(parse_hex("#a中bc"), Color32::GRAY);
        assert_eq!(parse_hex("#zzzzzz"), Color32::GRAY);
        assert_eq!(parse_hex("#0E1014"), Color32::from_rgb(0x0E, 0x10, 0x14));
    }

    #[test]
    fn plugin_theme_aliases_map_to_accent_and_switch_tokens() {
        let mut json: serde_json::Value =
            serde_json::from_str(include_str!("../assets/themes/dark.json")).unwrap_or_default();
        if let Some(map) = json.as_object_mut() {
            map.remove("on_accent");
            map.remove("track_off");
            map.insert("text_on_accent".into(), "#123456".into());
            map.insert("switch_off".into(), "#654321".into());
        }
        let tokens = DesignTokens::from_json(&json.to_string()).unwrap();
        assert_eq!(tokens.on_accent, Color32::from_rgb(0x12, 0x34, 0x56));
        assert_eq!(tokens.track_off, Color32::from_rgb(0x65, 0x43, 0x21));
    }

    #[test]
    fn out_of_range_sizes_from_a_theme_plugin_fall_back_to_defaults() {
        let mut json: serde_json::Value =
            serde_json::from_str(include_str!("../assets/themes/dark.json")).unwrap();
        json["spacing_lg"] = serde_json::json!(-200.0);
        json["font_body"] = serde_json::json!(0.0);
        json["radius_sm"] = serde_json::json!(1e9);
        let tokens = DesignTokens::from_json(&json.to_string()).unwrap();
        assert!(tokens.spacing_lg >= 0.0);
        assert!(tokens.font_body >= 8.0);
        assert!(tokens.radius_sm <= 24.0);
        assert_eq!(
            tokens.spacing_md,
            DesignTokens::dark().spacing_md,
            "valid tokens are kept"
        );
    }
}
