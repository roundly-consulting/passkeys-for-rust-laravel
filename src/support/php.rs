//! The PHP twin's value rules where Rust has no direct equivalent.

use serde_json::Value;

/// PHP's `(bool)` cast of a decoded JSON value: `false`, `0`, `0.0`, `""`, `"0"`, `[]` and `null`
/// are false, everything else is true.
pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64().is_some_and(|value| value != 0.0),
        Value::String(text) => !(text.is_empty() || text == "0"),
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => !members.is_empty(),
    }
}

/// PHP's `(string)` cast of a model attribute, or `None` for a missing or `null` one.
pub fn string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        Value::Bool(true) => Some("1".to_owned()),
        Value::Bool(false) => Some(String::new()),
        Value::Number(number) => Some(number.to_string()),
        Value::Array(_) | Value::Object(_) => Some("Array".to_owned()),
    }
}

/// A member of a PHP array decoded from JSON: an object's member, or a list's element when the
/// key is its index. `null` reads as missing (`??`).
pub fn member<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let found = match value {
        Value::Object(members) => members.get(key),
        Value::Array(items) => key.parse::<usize>().ok().and_then(|index| items.get(index)),
        _ => None,
    }?;
    (!found.is_null()).then_some(found)
}

/// The values of a PHP array decoded from JSON (an object's values or a list's elements), or
/// `None` when the value isn't an array.
pub fn array_values(value: &Value) -> Option<Vec<&Value>> {
    match value {
        Value::Object(members) => Some(members.values().collect()),
        Value::Array(items) => Some(items.iter().collect()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn casts_like_php() {
        assert!(!truthy(&json!(null)));
        assert!(!truthy(&json!("0")));
        assert!(!truthy(&json!(0)));
        assert!(!truthy(&json!([])));
        assert!(truthy(&json!("false")));
        assert!(truthy(&json!(1)));
        assert!(truthy(&json!({"a": 1})));
        assert_eq!(string(Some(&json!(true))).as_deref(), Some("1"));
        assert_eq!(string(Some(&json!(false))).as_deref(), Some(""));
        assert_eq!(string(Some(&json!(42))).as_deref(), Some("42"));
        assert_eq!(string(Some(&json!([1]))).as_deref(), Some("Array"));
        assert_eq!(string(Some(&json!(null))), None);
        assert_eq!(member(&json!(["a", "b"]), "1"), Some(&json!("b")));
        assert_eq!(member(&json!({"a": null}), "a"), None);
        assert_eq!(array_values(&json!("x")), None);
    }
}
