use crypto_for_rust_laravel::codec::base64url;
use serde_json::{Map, Value, json};

use crate::error::{ClientDataProblem, PasskeysError, Result};
use crate::support::php;

/// The browser's answer to [`CreationOptions`](crate::data::CreationOptions)
/// (`PublicKeyCredential` with an attestation response), decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationResponse {
    /// The credential id.
    pub raw_id: Vec<u8>,
    /// `clientDataJSON`, as the browser signed it.
    pub client_data_json: Vec<u8>,
    /// The CBOR attestation object.
    pub attestation_object: Vec<u8>,
    /// The transports the authenticator reported (strings only).
    pub transports: Vec<String>,
    /// The ceremony id the options carried.
    pub ceremony_id: Option<String>,
}

impl RegistrationResponse {
    /// Reads the JSON a browser posts: `rawId` (or `id`), `response.clientDataJSON` and
    /// `response.attestationObject` as unpadded base64url, optional `response.transports` and
    /// `ceremonyId`.
    ///
    /// # Errors
    ///
    /// [`PasskeysError::InvalidClientData`] for a missing or mistyped member or a bad encoding.
    pub fn from_value(payload: &Value) -> Result<Self> {
        let response = php::member(payload, "response")
            .filter(|response| response.is_object() || response.is_array())
            .ok_or(ClientDataProblem::Malformed)?;
        let raw_id = raw_id(payload)?;
        let client_data_json = text(response, "clientDataJSON")?;
        let attestation_object = text(response, "attestationObject")?;
        let transports = php::member(response, "transports")
            .and_then(php::array_values)
            .unwrap_or_default()
            .into_iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        Ok(Self {
            raw_id: decode(raw_id)?,
            client_data_json: decode(client_data_json)?,
            attestation_object: decode(attestation_object)?,
            transports,
            ceremony_id: ceremony_id(payload),
        })
    }

    /// The JSON a browser would post for this response.
    pub fn to_value(&self) -> Value {
        let mut payload = Map::new();
        payload.insert("id".to_owned(), json!(base64url::encode(&self.raw_id)));
        payload.insert("rawId".to_owned(), json!(base64url::encode(&self.raw_id)));
        payload.insert("type".to_owned(), json!("public-key"));
        payload.insert(
            "response".to_owned(),
            json!({
                "clientDataJSON": base64url::encode(&self.client_data_json),
                "attestationObject": base64url::encode(&self.attestation_object),
                "transports": self.transports,
            }),
        );
        if let Some(ceremony_id) = &self.ceremony_id {
            payload.insert("ceremonyId".to_owned(), json!(ceremony_id));
        }
        Value::Object(payload)
    }
}

impl TryFrom<&Value> for RegistrationResponse {
    type Error = PasskeysError;

    fn try_from(payload: &Value) -> Result<Self> {
        Self::from_value(payload)
    }
}

/// The browser's answer to [`RequestOptions`](crate::data::RequestOptions)
/// (`PublicKeyCredential` with an assertion response), decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResponse {
    /// The credential id.
    pub raw_id: Vec<u8>,
    /// `clientDataJSON`, as the browser signed it.
    pub client_data_json: Vec<u8>,
    /// The authenticator data.
    pub authenticator_data: Vec<u8>,
    /// The signature over `authenticatorData ‖ SHA-256(clientDataJSON)`.
    pub signature: Vec<u8>,
    /// The user handle a discoverable credential returned (`None` when absent or empty).
    pub user_handle: Option<Vec<u8>>,
    /// The ceremony id the options carried.
    pub ceremony_id: Option<String>,
}

impl AuthenticationResponse {
    /// Reads the JSON a browser posts: `rawId` (or `id`), `response.clientDataJSON`,
    /// `response.authenticatorData` and `response.signature` as unpadded base64url, optional
    /// `response.userHandle` and `ceremonyId`.
    ///
    /// # Errors
    ///
    /// [`PasskeysError::InvalidClientData`] for a missing or mistyped member or a bad encoding.
    pub fn from_value(payload: &Value) -> Result<Self> {
        let response = php::member(payload, "response")
            .filter(|response| response.is_object() || response.is_array())
            .ok_or(ClientDataProblem::Malformed)?;
        let raw_id = raw_id(payload)?;
        let client_data_json = text(response, "clientDataJSON")?;
        let authenticator_data = text(response, "authenticatorData")?;
        let signature = text(response, "signature")?;
        let user_handle = match php::member(response, "userHandle").and_then(Value::as_str) {
            Some(handle) if !handle.is_empty() => Some(decode(handle)?),
            _ => None,
        };
        Ok(Self {
            raw_id: decode(raw_id)?,
            client_data_json: decode(client_data_json)?,
            authenticator_data: decode(authenticator_data)?,
            signature: decode(signature)?,
            user_handle,
            ceremony_id: ceremony_id(payload),
        })
    }

    /// The JSON a browser would post for this response.
    pub fn to_value(&self) -> Value {
        let mut payload = Map::new();
        payload.insert("id".to_owned(), json!(base64url::encode(&self.raw_id)));
        payload.insert("rawId".to_owned(), json!(base64url::encode(&self.raw_id)));
        payload.insert("type".to_owned(), json!("public-key"));
        payload.insert(
            "response".to_owned(),
            json!({
                "clientDataJSON": base64url::encode(&self.client_data_json),
                "authenticatorData": base64url::encode(&self.authenticator_data),
                "signature": base64url::encode(&self.signature),
                "userHandle": self.user_handle.as_ref().map(base64url::encode),
            }),
        );
        if let Some(ceremony_id) = &self.ceremony_id {
            payload.insert("ceremonyId".to_owned(), json!(ceremony_id));
        }
        Value::Object(payload)
    }
}

impl TryFrom<&Value> for AuthenticationResponse {
    type Error = PasskeysError;

    fn try_from(payload: &Value) -> Result<Self> {
        Self::from_value(payload)
    }
}

/// `rawId`, or `id` when `rawId` is missing or null.
fn raw_id(payload: &Value) -> Result<&str> {
    php::member(payload, "rawId")
        .or_else(|| php::member(payload, "id"))
        .and_then(Value::as_str)
        .ok_or_else(|| ClientDataProblem::Malformed.into())
}

fn text<'a>(response: &'a Value, key: &str) -> Result<&'a str> {
    php::member(response, key)
        .and_then(Value::as_str)
        .ok_or_else(|| ClientDataProblem::Malformed.into())
}

fn ceremony_id(payload: &Value) -> Option<String> {
    php::member(payload, "ceremonyId")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn decode(text: &str) -> Result<Vec<u8>> {
    base64url::decode(text).map_err(|_| ClientDataProblem::Malformed.into())
}
