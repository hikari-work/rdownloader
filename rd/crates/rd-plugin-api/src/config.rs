//! JSON-schema-subset validation and per-plugin config storage.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::Value;

/// Config schema / store errors with the failing path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("unknown schema keyword {keyword} at {path}")]
    UnknownKeyword { keyword: String, path: String },
    #[error("invalid schema at {path}: {reason}")]
    InvalidSchema { path: String, reason: String },
    #[error("value for {key} has wrong type, expected {expected}")]
    TypeMismatch { key: String, expected: &'static str },
    #[error("value for {key} is out of range: {message}")]
    OutOfRange { key: String, message: String },
    #[error("value for {key} is not one of the allowed choices")]
    NotInEnum { key: String },
}

/// Allowed scalar/container types in the config schema subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigType {
    Object,
    String,
    Boolean,
    Integer,
    Number,
    Array,
}

impl ConfigType {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "object" => Some(Self::Object),
            "string" => Some(Self::String),
            "boolean" => Some(Self::Boolean),
            "integer" => Some(Self::Integer),
            "number" => Some(Self::Number),
            "array" => Some(Self::Array),
            _ => None,
        }
    }
}

/// UI widget hint for a config property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigUi {
    Text,
    Password,
    Checkbox,
    Select,
    Number,
}

impl ConfigUi {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "text" => Some(Self::Text),
            "password" => Some(Self::Password),
            "checkbox" => Some(Self::Checkbox),
            "select" => Some(Self::Select),
            "number" => Some(Self::Number),
            _ => None,
        }
    }
}

/// One property node in a [`ConfigSchema`].
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigProperty {
    pub value_type: ConfigType,
    pub properties: BTreeMap<String, ConfigProperty>,
    pub default: Option<Value>,
    pub choices: Option<Vec<Value>>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub items: Option<Box<ConfigProperty>>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub group: Option<String>,
    pub order: Option<i64>,
    pub advanced: bool,
    pub ui: Option<ConfigUi>,
}

/// Plugin config schema; root is always an object.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigSchema {
    pub title: Option<String>,
    pub description: Option<String>,
    pub properties: BTreeMap<String, ConfigProperty>,
}

/// Alias matching the plugin-system documentation name.
pub type PluginConfigSchema = ConfigSchema;

const PROPERTY_KEYWORDS: &[&str] = &[
    "type",
    "properties",
    "default",
    "enum",
    "minimum",
    "maximum",
    "items",
    "title",
    "description",
    "group",
    "order",
    "advanced",
    "ui",
];

impl ConfigSchema {
    /// Parse and validate a JSON schema subset value.
    pub fn from_value(value: &Value) -> Result<Self, ConfigError> {
        let map = value
            .as_object()
            .ok_or_else(|| ConfigError::InvalidSchema {
                path: "$".to_string(),
                reason: "schema root must be an object".to_string(),
            })?;
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "type" | "properties" | "title" | "description"
            ) {
                return Err(ConfigError::UnknownKeyword {
                    keyword: key.clone(),
                    path: "$".to_string(),
                });
            }
        }
        match map.get("type").and_then(Value::as_str) {
            Some("object") => {}
            Some(other) => {
                return Err(ConfigError::InvalidSchema {
                    path: "$.type".to_string(),
                    reason: format!("root type must be object, got {other}"),
                });
            }
            None => {
                return Err(ConfigError::InvalidSchema {
                    path: "$.type".to_string(),
                    reason: "missing root type".to_string(),
                });
            }
        }
        let title = parse_opt_string(map.get("title"), "$.title")?;
        let description = parse_opt_string(map.get("description"), "$.description")?;
        let mut properties = BTreeMap::new();
        if let Some(props) = map.get("properties") {
            let props = props
                .as_object()
                .ok_or_else(|| ConfigError::InvalidSchema {
                    path: "$.properties".to_string(),
                    reason: "properties must be an object".to_string(),
                })?;
            for (name, node) in props {
                let path = format!("$.properties.{name}");
                let property = parse_property(node, &path)?;
                properties.insert(name.clone(), property);
            }
        }
        Ok(Self {
            title,
            description,
            properties,
        })
    }

    /// Default values declared by the schema.
    pub fn defaults(&self) -> BTreeMap<String, Value> {
        self.properties
            .iter()
            .filter_map(|(name, prop)| prop.default.clone().map(|v| (name.clone(), v)))
            .collect()
    }

    /// Insert declared defaults for keys missing from `values`.
    pub fn apply_defaults(&self, values: &mut BTreeMap<String, Value>) {
        for (name, prop) in &self.properties {
            if !values.contains_key(name) {
                if let Some(default) = &prop.default {
                    values.insert(name.clone(), default.clone());
                }
            }
        }
    }

    /// Validate a single key/value; keys not declared by the schema are preserved unchecked.
    pub fn validate_key(&self, key: &str, value: &Value) -> Result<(), ConfigError> {
        if let Some(prop) = self.properties.get(key) {
            prop.validate(key, value)?;
        }
        Ok(())
    }

    /// Validate all declared keys present in `values`.
    pub fn validate_config(&self, values: &BTreeMap<String, Value>) -> Result<(), ConfigError> {
        for (key, prop) in &self.properties {
            if let Some(value) = values.get(key) {
                prop.validate(key, value)?;
            }
        }
        Ok(())
    }
}

fn parse_opt_string(value: Option<&Value>, path: &str) -> Result<Option<String>, ConfigError> {
    match value {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ConfigError::InvalidSchema {
            path: path.to_string(),
            reason: "must be a string".to_string(),
        }),
    }
}

fn parse_property(value: &Value, path: &str) -> Result<ConfigProperty, ConfigError> {
    let map = value
        .as_object()
        .ok_or_else(|| ConfigError::InvalidSchema {
            path: path.to_string(),
            reason: "property schema must be an object".to_string(),
        })?;
    for key in map.keys() {
        if !PROPERTY_KEYWORDS.contains(&key.as_str()) {
            return Err(ConfigError::UnknownKeyword {
                keyword: key.clone(),
                path: path.to_string(),
            });
        }
    }
    let type_name =
        map.get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| ConfigError::InvalidSchema {
                path: path.to_string(),
                reason: "missing type".to_string(),
            })?;
    let value_type = ConfigType::parse(type_name).ok_or_else(|| ConfigError::InvalidSchema {
        path: path.to_string(),
        reason: format!("unsupported type {type_name}"),
    })?;

    let mut properties = BTreeMap::new();
    if let Some(nodes) = map.get("properties") {
        if value_type != ConfigType::Object {
            return Err(ConfigError::InvalidSchema {
                path: path.to_string(),
                reason: "properties is only allowed on object schemas".to_string(),
            });
        }
        let nodes = nodes
            .as_object()
            .ok_or_else(|| ConfigError::InvalidSchema {
                path: format!("{path}.properties"),
                reason: "properties must be an object".to_string(),
            })?;
        for (name, node) in nodes {
            let child_path = format!("{path}.properties.{name}");
            properties.insert(name.clone(), parse_property(node, &child_path)?);
        }
    }

    let mut items = None;
    if let Some(node) = map.get("items") {
        if value_type != ConfigType::Array {
            return Err(ConfigError::InvalidSchema {
                path: path.to_string(),
                reason: "items is only allowed on array schemas".to_string(),
            });
        }
        items = Some(Box::new(parse_property(node, &format!("{path}.items"))?));
    }

    let minimum = parse_opt_number(map.get("minimum"), path, "minimum")?;
    let maximum = parse_opt_number(map.get("maximum"), path, "maximum")?;
    if (minimum.is_some() || maximum.is_some())
        && !matches!(value_type, ConfigType::Integer | ConfigType::Number)
    {
        return Err(ConfigError::InvalidSchema {
            path: path.to_string(),
            reason: "minimum/maximum only allowed on numeric schemas".to_string(),
        });
    }

    let choices = match map.get("enum") {
        None => None,
        Some(Value::Array(values)) => {
            if values.is_empty() {
                return Err(ConfigError::InvalidSchema {
                    path: format!("{path}.enum"),
                    reason: "enum must not be empty".to_string(),
                });
            }
            Some(values.clone())
        }
        Some(_) => {
            return Err(ConfigError::InvalidSchema {
                path: format!("{path}.enum"),
                reason: "enum must be an array".to_string(),
            });
        }
    };

    let ui = match map.get("ui") {
        None => None,
        Some(Value::String(s)) => {
            Some(
                ConfigUi::parse(s).ok_or_else(|| ConfigError::InvalidSchema {
                    path: format!("{path}.ui"),
                    reason: format!("unsupported ui widget {s}"),
                })?,
            )
        }
        Some(_) => {
            return Err(ConfigError::InvalidSchema {
                path: format!("{path}.ui"),
                reason: "ui must be a string".to_string(),
            });
        }
    };

    let advanced = match map.get("advanced") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ConfigError::InvalidSchema {
                path: format!("{path}.advanced"),
                reason: "advanced must be a boolean".to_string(),
            });
        }
    };

    let order = match map.get("order") {
        None => None,
        Some(v) => Some(v.as_i64().ok_or_else(|| ConfigError::InvalidSchema {
            path: format!("{path}.order"),
            reason: "order must be an integer".to_string(),
        })?),
    };

    let property = ConfigProperty {
        value_type,
        properties,
        default: map.get("default").cloned(),
        choices,
        minimum,
        maximum,
        items,
        title: parse_opt_string(map.get("title"), &format!("{path}.title"))?,
        description: parse_opt_string(map.get("description"), &format!("{path}.description"))?,
        group: parse_opt_string(map.get("group"), &format!("{path}.group"))?,
        order,
        advanced,
        ui,
    };
    property.validate_schema(path)?;
    Ok(property)
}

fn parse_opt_number(
    value: Option<&Value>,
    path: &str,
    field: &str,
) -> Result<Option<f64>, ConfigError> {
    match value {
        None => Ok(None),
        Some(v) => v
            .as_f64()
            .map(Some)
            .ok_or_else(|| ConfigError::InvalidSchema {
                path: format!("{path}.{field}"),
                reason: format!("{field} must be a number"),
            }),
    }
}

impl ConfigProperty {
    fn validate_schema(&self, path: &str) -> Result<(), ConfigError> {
        if let (Some(min), Some(max)) = (self.minimum, self.maximum) {
            if min > max {
                return Err(ConfigError::InvalidSchema {
                    path: path.to_string(),
                    reason: "minimum is greater than maximum".to_string(),
                });
            }
        }
        if let Some(choices) = &self.choices {
            for choice in choices {
                self.validate_type_and_bounds(path, choice)?;
            }
        }
        if let Some(default) = &self.default {
            self.validate(path, default)?;
        }
        Ok(())
    }

    fn validate_type_and_bounds(&self, key: &str, value: &Value) -> Result<(), ConfigError> {
        match self.value_type {
            ConfigType::Object => {
                let map = value.as_object().ok_or_else(|| ConfigError::TypeMismatch {
                    key: key.to_string(),
                    expected: "object",
                })?;
                for (name, prop) in &self.properties {
                    if let Some(child) = map.get(name) {
                        prop.validate(&format!("{key}.{name}"), child)?;
                    }
                }
            }
            ConfigType::String => {
                if !value.is_string() {
                    return Err(ConfigError::TypeMismatch {
                        key: key.to_string(),
                        expected: "string",
                    });
                }
            }
            ConfigType::Boolean => {
                if !value.is_boolean() {
                    return Err(ConfigError::TypeMismatch {
                        key: key.to_string(),
                        expected: "boolean",
                    });
                }
            }
            ConfigType::Integer => {
                if !(value.is_i64() || value.is_u64()) {
                    return Err(ConfigError::TypeMismatch {
                        key: key.to_string(),
                        expected: "integer",
                    });
                }
            }
            ConfigType::Number => {
                if !value.is_number() {
                    return Err(ConfigError::TypeMismatch {
                        key: key.to_string(),
                        expected: "number",
                    });
                }
            }
            ConfigType::Array => {
                let array = value.as_array().ok_or_else(|| ConfigError::TypeMismatch {
                    key: key.to_string(),
                    expected: "array",
                })?;
                if let Some(items) = &self.items {
                    for (index, item) in array.iter().enumerate() {
                        items.validate(&format!("{key}[{index}]"), item)?;
                    }
                }
            }
        }
        if matches!(self.value_type, ConfigType::Integer | ConfigType::Number) {
            if let Some(number) = value.as_f64() {
                if let Some(min) = self.minimum {
                    if number < min {
                        return Err(ConfigError::OutOfRange {
                            key: key.to_string(),
                            message: format!("{number} is below minimum {min}"),
                        });
                    }
                }
                if let Some(max) = self.maximum {
                    if number > max {
                        return Err(ConfigError::OutOfRange {
                            key: key.to_string(),
                            message: format!("{number} is above maximum {max}"),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate `value` against this property schema.
    pub fn validate(&self, key: &str, value: &Value) -> Result<(), ConfigError> {
        self.validate_type_and_bounds(key, value)?;
        if let Some(choices) = &self.choices {
            if !choices.contains(value) {
                return Err(ConfigError::NotInEnum {
                    key: key.to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Per-plugin key/value config store; unknown keys are preserved.
pub trait PluginConfigStore: Send + Sync {
    /// Read a value.
    fn get(&self, key: &str) -> Option<Value>;
    /// Validate and write a value.
    fn set(&self, key: &str, value: Value) -> Result<(), ConfigError>;
    /// Remove a key; absent keys are not an error.
    fn remove(&self, key: &str) -> Result<(), ConfigError>;
    /// All stored keys in deterministic order.
    fn keys(&self) -> Vec<String>;
    /// Snapshot of all stored values.
    fn snapshot(&self) -> BTreeMap<String, Value> {
        self.keys()
            .into_iter()
            .filter_map(|key| self.get(&key).map(|value| (key, value)))
            .collect()
    }
}

#[derive(Debug)]
struct MemoryStoreInner {
    schema: Option<ConfigSchema>,
    values: BTreeMap<String, Value>,
}

/// In-memory [`PluginConfigStore`] used by tests and plugins without persistence.
#[derive(Debug)]
pub struct MemoryPluginConfigStore {
    inner: Mutex<MemoryStoreInner>,
}

impl Default for MemoryPluginConfigStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryPluginConfigStore {
    /// Empty store without schema validation.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MemoryStoreInner {
                schema: None,
                values: BTreeMap::new(),
            }),
        }
    }

    /// Store validating declared keys and pre-filled with schema defaults.
    pub fn with_schema(schema: ConfigSchema) -> Self {
        let mut values = BTreeMap::new();
        schema.apply_defaults(&mut values);
        Self {
            inner: Mutex::new(MemoryStoreInner {
                schema: Some(schema),
                values,
            }),
        }
    }

    /// Build from an optional schema.
    pub fn from_schema(schema: Option<ConfigSchema>) -> Self {
        match schema {
            Some(schema) => Self::with_schema(schema),
            None => Self::new(),
        }
    }
}

impl PluginConfigStore for MemoryPluginConfigStore {
    fn get(&self, key: &str) -> Option<Value> {
        self.inner
            .lock()
            .expect("plugin config store lock poisoned")
            .values
            .get(key)
            .cloned()
    }

    fn set(&self, key: &str, value: Value) -> Result<(), ConfigError> {
        let mut inner = self
            .inner
            .lock()
            .expect("plugin config store lock poisoned");
        if let Some(schema) = &inner.schema {
            schema.validate_key(key, &value)?;
        }
        inner.values.insert(key.to_string(), value);
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<(), ConfigError> {
        self.inner
            .lock()
            .expect("plugin config store lock poisoned")
            .values
            .remove(key);
        Ok(())
    }

    fn keys(&self) -> Vec<String> {
        self.inner
            .lock()
            .expect("plugin config store lock poisoned")
            .values
            .keys()
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_schema() -> ConfigSchema {
        ConfigSchema::from_value(&json!({
            "type": "object",
            "properties": {
                "api_key": { "type": "string", "default": "", "ui": "password", "group": "Account", "order": 10 },
                "chunk_limit": { "type": "integer", "default": 4, "minimum": 1, "maximum": 20 },
                "ignore_retry_tasks": {
                    "type": "array",
                    "default": [],
                    "items": { "type": "string", "enum": ["CAPTCHA", "PASSWORD"] }
                }
            }
        }))
        .expect("valid schema")
    }

    #[test]
    fn schema_parses_defaults_and_metadata() {
        let schema = sample_schema();
        let key = &schema.properties["api_key"];
        assert_eq!(key.ui, Some(ConfigUi::Password));
        assert_eq!(key.group.as_deref(), Some("Account"));
        assert_eq!(key.order, Some(10));
        let defaults = schema.defaults();
        assert_eq!(defaults.get("chunk_limit"), Some(&json!(4)));
        assert_eq!(defaults.len(), 3);
    }

    #[test]
    fn schema_rejects_unknown_keywords_and_bad_defaults() {
        let unknown = json!({ "type": "object", "properties": { "a": { "type": "string", "pattern": "x" } } });
        assert!(matches!(
            ConfigSchema::from_value(&unknown),
            Err(ConfigError::UnknownKeyword { .. })
        ));
        let bad_default = json!({ "type": "object", "properties": { "a": { "type": "integer", "default": "x" } } });
        assert!(matches!(
            ConfigSchema::from_value(&bad_default),
            Err(ConfigError::TypeMismatch { .. })
        ));
        let bad_root = json!({ "type": "string" });
        assert!(matches!(
            ConfigSchema::from_value(&bad_root),
            Err(ConfigError::InvalidSchema { .. })
        ));
    }

    #[test]
    fn store_validates_declared_keys_and_preserves_unknown() {
        let store = MemoryPluginConfigStore::with_schema(sample_schema());
        assert_eq!(store.get("chunk_limit"), Some(json!(4)));
        store.set("chunk_limit", json!(8)).expect("valid value");
        assert!(matches!(
            store.set("chunk_limit", json!(99)),
            Err(ConfigError::OutOfRange { .. })
        ));
        assert!(matches!(
            store.set("chunk_limit", json!("many")),
            Err(ConfigError::TypeMismatch { .. })
        ));
        store
            .set("ignore_retry_tasks", json!(["CAPTCHA"]))
            .expect("valid array");
        assert!(matches!(
            store.set("ignore_retry_tasks", json!(["NOPE"])),
            Err(ConfigError::NotInEnum { .. })
        ));
        store
            .set("legacy_flag", json!(true))
            .expect("unknown keys kept");
        assert_eq!(store.get("legacy_flag"), Some(json!(true)));
        assert_eq!(
            store.keys(),
            vec![
                "api_key",
                "chunk_limit",
                "ignore_retry_tasks",
                "legacy_flag"
            ]
        );
        store.remove("legacy_flag").expect("remove");
        assert_eq!(store.get("legacy_flag"), None);
    }
}
