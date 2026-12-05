use serde_json::Value;

use crate::error::{ClientDataProblem, Result};
use crate::support::php;

/// The members of `clientDataJSON` a relying party checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientData {
    /// `webauthn.create` or `webauthn.get`.
    pub type_: String,
    /// The base64url challenge the browser signed.
    pub challenge: String,
    /// The origin the ceremony ran on.
    pub origin: String,
    /// Whether it ran in a cross-origin frame.
    pub cross_origin: bool,
}

impl ClientData {
    /// Reads `clientDataJSON`: an object with string `type`, `challenge` and `origin`;
    /// `crossOrigin` is read as PHP's `(bool)` cast.
    ///
    /// # Errors
    ///
    /// Bytes that aren't a JSON object with those three strings.
    pub fn from_json(json: &[u8]) -> Result<Self> {
        let decoded: Value = serde_json::from_slice(json).map_err(|_| ClientDataProblem::Malformed)?;
        if !matches!(decoded, Value::Object(_) | Value::Array(_)) {
            return Err(ClientDataProblem::Malformed.into());
        }
        let text = |key: &str| {
            php::member(&decoded, key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(ClientDataProblem::Malformed)
        };
        Ok(Self {
            type_: text("type")?,
            challenge: text("challenge")?,
            origin: text("origin")?,
            cross_origin: php::member(&decoded, "crossOrigin").is_some_and(php::truthy),
        })
    }
}
