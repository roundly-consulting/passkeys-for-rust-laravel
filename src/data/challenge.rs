use serde_json::{Map, Value, json};

use crate::enums::{CeremonyType, UserVerification};
use crate::support::php;

/// What the challenge store keeps for one ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeData {
    /// The base64url challenge.
    pub challenge: String,
    /// The user verification the ceremony asked for.
    pub user_verification: UserVerification,
    /// The COSE algorithms offered.
    pub algorithms: Vec<i64>,
    /// The ceremony it was issued for.
    pub type_: CeremonyType,
    /// The user it was issued to (registration, or a sign-in for a known user).
    pub user_handle: Option<String>,
    /// The `credential_id_hash`es a bound sign-in may use (empty: any of the user's).
    pub allowed_credential_hashes: Vec<String>,
}

impl ChallengeData {
    /// The stored form, with the PHP twin's keys.
    pub fn to_value(&self) -> Value {
        json!({
            "challenge": self.challenge,
            "user_verification": self.user_verification.as_str(),
            "algorithms": self.algorithms,
            "type": self.type_.as_str(),
            "user_handle": self.user_handle,
            "allowed_credential_hashes": self.allowed_credential_hashes,
        })
    }

    /// Reads the stored form tolerantly, as PHP does: mistyped list items are dropped, an
    /// unknown type reads as a registration, a missing user verification as `preferred`.
    ///
    /// `None` when `data` isn't an object, or names a user verification that doesn't exist.
    pub fn from_value(data: &Value) -> Option<Self> {
        let members: &Map<String, Value> = data.as_object()?;
        let get = |key: &str| members.get(key).filter(|value| !value.is_null());
        let list = |key: &str| get(key).and_then(php::array_values).unwrap_or_default();
        let user_verification = match get("user_verification").and_then(Value::as_str) {
            Some(value) => UserVerification::from_value(value)?,
            None => UserVerification::Preferred,
        };
        Some(Self {
            challenge: get("challenge").and_then(Value::as_str).unwrap_or_default().to_owned(),
            user_verification,
            algorithms: list("algorithms").into_iter().filter_map(Value::as_i64).collect(),
            type_: get("type")
                .and_then(Value::as_str)
                .and_then(CeremonyType::from_value)
                .unwrap_or(CeremonyType::Registration),
            user_handle: get("user_handle").and_then(Value::as_str).map(str::to_owned),
            allowed_credential_hashes: list("allowed_credential_hashes")
                .into_iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        })
    }
}
