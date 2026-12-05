//! Lookups in decoded CBOR the way PHP reads its decoded arrays: a byte string and a text
//! string are both a PHP string, a CBOR array and a CBOR map are both a PHP array.

use crypto_for_rust_laravel::cose::{CborKey, CborValue};

/// A decoded PHP array: a CBOR map's entries, or a CBOR array's items under integer keys.
pub type Entries = Vec<(CborKey, CborValue)>;

/// The entries of a PHP array, or `None` when `value` isn't one.
pub fn entries(value: CborValue) -> Option<Entries> {
    match value {
        CborValue::Map(entries) => Some(entries),
        CborValue::Array(items) => Some(
            items
                .into_iter()
                .zip(0_i64..)
                .map(|(item, index)| (CborKey::Integer(index), item))
                .collect(),
        ),
        _ => None,
    }
}

/// Whether `key` is present, whatever its value (PHP `array_key_exists`).
pub fn has(entries: &Entries, key: &str) -> bool {
    entries.iter().any(|(candidate, _)| is_key(candidate, key))
}

/// The value under `key`; `null` reads as missing (PHP `??`).
pub fn get<'a>(entries: &'a Entries, key: &str) -> Option<&'a CborValue> {
    entries
        .iter()
        .find(|(candidate, _)| is_key(candidate, key))
        .map(|(_, value)| value)
        .filter(|value| !matches!(value, CborValue::Null))
}

/// The bytes of a PHP string (a CBOR byte or text string).
pub fn string(value: &CborValue) -> Option<&[u8]> {
    match value {
        CborValue::Bytes(bytes) => Some(bytes),
        CborValue::Text(text) => Some(text.as_bytes()),
        _ => None,
    }
}

/// The values of a PHP array (a CBOR array's items or a CBOR map's values), in order.
pub fn values(value: &CborValue) -> Option<Vec<&CborValue>> {
    match value {
        CborValue::Array(items) => Some(items.iter().collect()),
        CborValue::Map(entries) => Some(entries.iter().map(|(_, value)| value).collect()),
        _ => None,
    }
}

fn is_key(candidate: &CborKey, key: &str) -> bool {
    matches!(candidate, CborKey::String(bytes) if bytes == key.as_bytes())
}
