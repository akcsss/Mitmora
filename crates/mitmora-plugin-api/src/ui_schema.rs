//! Declarative UI component schema for plugins (ADR-0010 §3 & §6).
//!
//! Plugins never draw `egui` directly; they emit a tree of [`UiNode`] values that `mitmora-ui`
//! renders using the active design tokens.

use serde::{Deserialize, Deserializer, Serialize};

/// A declarative UI node rendered by the host UI using the active theme.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
#[non_exhaustive]
pub enum UiNode {
    /// Plain styled text label.
    Text {
        /// Text content.
        text: String,
        /// Visual emphasis (`normal`, `muted`, `strong`, `accent`, `warning`, `error`).
        #[serde(default)]
        tone: TextTone,
    },
    /// Monospace code block (read-only).
    Code {
        /// Optional language hint (e.g. `json`, `http`).
        #[serde(default)]
        language: Option<String>,
        /// Source text.
        content: String,
    },
    /// Key-value metadata table.
    KeyValue {
        /// Ordered `(key, value)` pairs.
        rows: Vec<(String, String)>,
    },
    /// Tabular data with headers and string cells.
    Table {
        /// Column headings.
        columns: Vec<String>,
        /// Row values (same length as `columns`).
        rows: Vec<Vec<String>>,
        /// Optional relative column width weights (same length as `columns`; 0 means default).
        #[serde(default, deserialize_with = "de_clamped_u8_vec")]
        weights: Vec<u8>,
    },
    /// Compact status pill badge.
    Badge {
        /// Badge text.
        label: String,
        /// Semantic color tone.
        #[serde(default)]
        tone: TextTone,
    },
    /// Action button that invokes a plugin callback id when clicked.
    Button {
        /// Button label.
        label: String,
        /// Callback identifier passed back to the plugin.
        action: String,
    },
    /// Inputs submitted together to one callback.
    Form {
        /// Stable identity of the form on its surface.
        id: String,
        /// Editable values.
        fields: Vec<FormField>,
        /// Submit button text.
        label: String,
        /// Callback identifier.
        action: String,
    },
    /// Rows that can dispatch a callback with their stable value.
    ActionTable {
        /// Column headings for data columns (an optional trailing empty heading for the action
        /// column is also accepted).
        columns: Vec<String>,
        /// Rows to display.
        rows: Vec<ActionRow>,
        /// Label of each row's button.
        label: String,
        /// Callback identifier.
        action: String,
        /// Optional relative column width weights (for data columns; 0 means default).
        #[serde(default, deserialize_with = "de_clamped_u8_vec")]
        weights: Vec<u8>,
    },
    /// Collapsible section with a title and nested nodes.
    Collapsible {
        /// Section title.
        title: String,
        /// Whether the section starts expanded.
        #[serde(default)]
        open: bool,
        /// Child nodes shown while expanded.
        children: Vec<UiNode>,
    },
    /// Tab strip switching between named child views.
    Tabs {
        /// Stable identity for persisting the selected tab.
        id: String,
        /// Tabs rendered in order.
        tabs: Vec<TabItem>,
    },
    /// Horizontal progress or proportion bar (`value` clamped to `0..=100`).
    Bar {
        /// Bar label.
        label: String,
        /// Percentage fill in `0..=100` (accepts integer or floating-point numbers and clamps).
        #[serde(deserialize_with = "de_clamped_percent")]
        value: u8,
        /// Optional trailing detail text (e.g. `"42 ms"` or `"3 / 10"`).
        #[serde(default)]
        detail: Option<String>,
        /// Semantic color tone.
        #[serde(default)]
        tone: TextTone,
    },
    /// Horizontal divider line.
    Divider,
    /// Vertical stack of child nodes.
    Column {
        /// Child nodes in top-down order.
        children: Vec<UiNode>,
    },
    /// Horizontal row of child nodes.
    Row {
        /// Child nodes in left-to-right order.
        children: Vec<UiNode>,
    },
}

/// One tab inside [`UiNode::Tabs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabItem {
    /// Stable tab identifier.
    pub id: String,
    /// Visible tab label.
    pub label: String,
    /// Tab body.
    pub content: Box<UiNode>,
}

/// A labeled input in a plugin form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormField {
    /// Key in the submitted values.
    pub id: String,
    /// The label for this control.
    pub label: String,
    /// Control and its initial value.
    #[serde(flatten)]
    pub control: FormControl,
}

/// Controls supported in a plugin form.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum FormControl {
    /// A single line of text.
    Text {
        /// Initial text.
        value: String,
    },
    /// A multi-line text input.
    Textarea {
        /// Initial text.
        value: String,
        /// Optional desired visible line count (clamped by the UI).
        #[serde(default, deserialize_with = "de_opt_clamped_u8")]
        rows: Option<u8>,
    },
    /// A masked single-line secret input (e.g. API key or token).
    Secret {
        /// Initial secret value.
        value: String,
    },
    /// A signed integer input.
    Number {
        /// Initial numeric value.
        #[serde(deserialize_with = "de_rounded_i64")]
        value: i64,
        /// Optional inclusive lower bound.
        #[serde(default, deserialize_with = "de_opt_rounded_i64")]
        min: Option<i64>,
        /// Optional inclusive upper bound.
        #[serde(default, deserialize_with = "de_opt_rounded_i64")]
        max: Option<i64>,
        /// Optional increment step.
        #[serde(default, deserialize_with = "de_opt_rounded_i64")]
        step: Option<i64>,
    },
    /// A boolean checkbox.
    Checkbox {
        /// Initial checked state.
        value: bool,
    },
    /// A selection among named options.
    Select {
        /// Initial option value.
        value: String,
        /// Available options.
        options: Vec<SelectOption>,
    },
}

/// An option in a plugin form.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SelectOption {
    /// The value sent to the plugin.
    pub value: String,
    /// The text shown to the user.
    pub label: String,
}

/// A row in an interactive table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRow {
    /// Data cells.
    pub cells: Vec<String>,
    /// Stable value sent to the action as `values.row`.
    pub value: String,
}

/// Semantic text/badge color tone mapped to active theme tokens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TextTone {
    /// Standard foreground text.
    #[default]
    Normal,
    /// Secondary muted text.
    Muted,
    /// Emphasized bold foreground text.
    Strong,
    /// Theme brand accent.
    Accent,
    /// Positive / success state.
    Success,
    /// Warning highlight.
    Warning,
    /// Error / destructive highlight.
    Error,
}

fn clamp_number_to_u8(val: f64, max: u8) -> Result<u8, &'static str> {
    if !val.is_finite() {
        return Err("expected a finite number");
    }
    Ok(val.round().clamp(0.0, f64::from(max)) as u8)
}

fn de_clamped_percent<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let val = f64::deserialize(deserializer)?;
    clamp_number_to_u8(val, 100).map_err(serde::de::Error::custom)
}

fn de_opt_clamped_u8<'de, D>(deserializer: D) -> Result<Option<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<f64>::deserialize(deserializer)?;
    val.map(|n| clamp_number_to_u8(n, u8::MAX).map_err(serde::de::Error::custom))
        .transpose()
}

fn de_clamped_u8_vec<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Vec::<f64>::deserialize(deserializer)?;
    raw.into_iter()
        .map(|n| clamp_number_to_u8(n, u8::MAX).map_err(serde::de::Error::custom))
        .collect()
}

fn round_finite_i64(val: f64) -> Result<i64, &'static str> {
    if !val.is_finite() {
        return Err("expected a finite number");
    }
    Ok(val.round().clamp(i64::MIN as f64, i64::MAX as f64) as i64)
}

fn de_rounded_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    let val = f64::deserialize(deserializer)?;
    round_finite_i64(val).map_err(serde::de::Error::custom)
}

fn de_opt_rounded_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<f64>::deserialize(deserializer)?;
    val.map(|n| round_finite_i64(n).map_err(serde::de::Error::custom))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_declarative_ui_tree() {
        let tree = UiNode::Column {
            children: vec![
                UiNode::Text {
                    text: "JWT Claims".into(),
                    tone: TextTone::Strong,
                },
                UiNode::KeyValue {
                    rows: vec![("sub".into(), "user-42".into())],
                },
                UiNode::Divider,
                UiNode::Button {
                    label: "Verify".into(),
                    action: "verifyJwt".into(),
                },
            ],
        };
        let json = serde_json::to_string(&tree).unwrap();
        let back: UiNode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, tree);
    }

    #[test]
    fn round_trips_v1_2_nodes_and_form_controls() {
        let tree = UiNode::Column {
            children: vec![
                UiNode::Collapsible {
                    title: "Details".into(),
                    open: true,
                    children: vec![UiNode::Bar {
                        label: "TTFB".into(),
                        value: 65,
                        detail: Some("130 ms".into()),
                        tone: TextTone::Accent,
                    }],
                },
                UiNode::Tabs {
                    id: "inspect".into(),
                    tabs: vec![TabItem {
                        id: "raw".into(),
                        label: "Raw".into(),
                        content: Box::new(UiNode::Code {
                            language: Some("json".into()),
                            content: r#"{"ok":true}"#.into(),
                        }),
                    }],
                },
                UiNode::Table {
                    columns: vec!["Key".into(), "Value".into()],
                    rows: vec![vec!["a".into(), "1".into()]],
                    weights: vec![1, 3],
                },
                UiNode::Form {
                    id: "cfg".into(),
                    label: "Save".into(),
                    action: "save".into(),
                    fields: vec![
                        FormField {
                            id: "key".into(),
                            label: "API Key".into(),
                            control: FormControl::Secret {
                                value: "sk-123".into(),
                            },
                        },
                        FormField {
                            id: "notes".into(),
                            label: "Notes".into(),
                            control: FormControl::Textarea {
                                value: "line1\nline2".into(),
                                rows: Some(4),
                            },
                        },
                        FormField {
                            id: "timeout".into(),
                            label: "Timeout".into(),
                            control: FormControl::Number {
                                value: 5000,
                                min: Some(100),
                                max: Some(60_000),
                                step: Some(100),
                            },
                        },
                    ],
                },
            ],
        };
        let json = serde_json::to_string(&tree).unwrap();
        let back: UiNode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, tree);
    }

    #[test]
    fn numeric_ui_fields_accept_floats_and_clamp_gracefully() {
        let raw = r#"{
            "type": "column",
            "children": [
                { "type": "bar", "label": "Ratio", "value": 65.6 },
                { "type": "bar", "label": "Negative", "value": -12.3 },
                { "type": "bar", "label": "Overflow", "value": 300 },
                { "type": "table", "columns": ["A", "B"], "rows": [], "weights": [1.4, 999] }
            ]
        }"#;
        let parsed: UiNode = serde_json::from_str(raw).unwrap();
        let UiNode::Column { children } = parsed else {
            panic!("expected column");
        };
        assert!(matches!(children[0], UiNode::Bar { value: 66, .. }));
        assert!(matches!(children[1], UiNode::Bar { value: 0, .. }));
        assert!(matches!(children[2], UiNode::Bar { value: 100, .. }));
        assert!(matches!(
            &children[3],
            UiNode::Table { weights, .. } if weights == &[1, 255]
        ));
    }
}
