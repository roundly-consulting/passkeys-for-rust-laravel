use crypto_for_rust_laravel::codec::base64url;
use serde::Serialize;
use serde::ser::{SerializeMap, Serializer};
use serde_json::json;

use crate::enums::{AttestationConveyance, AuthenticatorAttachment, ResidentKey, UserVerification};

/// One credential in `excludeCredentials` / `allowCredentials`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialDescriptor {
    /// The raw credential id.
    pub id: Vec<u8>,
    /// Its transports (omitted from the JSON when empty).
    pub transports: Vec<String>,
}

impl Serialize for CredentialDescriptor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("type", "public-key")?;
        map.serialize_entry("id", &base64url::encode(&self.id))?;
        if !self.transports.is_empty() {
            map.serialize_entry("transports", &self.transports)?;
        }
        map.end()
    }
}

/// What `navigator.credentials.create()` needs, plus the ceremony id to post back. Serializes to
/// the PHP twin's JSON: `{ceremonyId, publicKey: {rp, user, challenge, pubKeyCredParams, timeout,
/// attestation, excludeCredentials, authenticatorSelection}}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreationOptions {
    /// The ceremony id: post it back with the response.
    pub ceremony_id: String,
    /// The relying party id.
    pub rp_id: String,
    /// The relying party name.
    pub rp_name: String,
    /// The raw user handle.
    pub user_handle: Vec<u8>,
    /// The account name.
    pub user_name: String,
    /// The display name.
    pub user_display_name: String,
    /// The base64url challenge.
    pub challenge: String,
    /// The offered COSE algorithms.
    pub algorithms: Vec<i64>,
    /// The timeout in milliseconds.
    pub timeout_ms: i64,
    /// The attestation conveyance.
    pub attestation: AttestationConveyance,
    /// User verification.
    pub user_verification: UserVerification,
    /// The user's existing credentials, so an authenticator doesn't register twice.
    pub exclude_credentials: Vec<CredentialDescriptor>,
    /// Resident keys.
    pub resident_key: ResidentKey,
    /// Which authenticators may take part.
    pub authenticator_attachment: Option<AuthenticatorAttachment>,
}

struct Selection<'a>(&'a CreationOptions);

impl Serialize for Selection<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("residentKey", &self.0.resident_key)?;
        map.serialize_entry("requireResidentKey", &self.0.resident_key.require_resident_key())?;
        map.serialize_entry("userVerification", &self.0.user_verification)?;
        if let Some(attachment) = self.0.authenticator_attachment {
            map.serialize_entry("authenticatorAttachment", &attachment)?;
        }
        map.end()
    }
}

struct CreationPublicKey<'a>(&'a CreationOptions);

impl Serialize for CreationPublicKey<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let options = self.0;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("rp", &Ordered(&[("id", &options.rp_id), ("name", &options.rp_name)]))?;
        map.serialize_entry(
            "user",
            &Ordered(&[
                ("id", &base64url::encode(&options.user_handle)),
                ("name", &options.user_name),
                ("displayName", &options.user_display_name),
            ]),
        )?;
        map.serialize_entry("challenge", &options.challenge)?;
        let params: Vec<_> = options.algorithms.iter().map(|alg| Param { alg: *alg }).collect();
        map.serialize_entry("pubKeyCredParams", &params)?;
        map.serialize_entry("timeout", &options.timeout_ms)?;
        map.serialize_entry("attestation", &options.attestation)?;
        map.serialize_entry("excludeCredentials", &options.exclude_credentials)?;
        map.serialize_entry("authenticatorSelection", &Selection(options))?;
        map.end()
    }
}

impl Serialize for CreationOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("ceremonyId", &self.ceremony_id)?;
        map.serialize_entry("publicKey", &CreationPublicKey(self))?;
        map.end()
    }
}

/// What `navigator.credentials.get()` needs, plus the ceremony id to post back. Serializes to the
/// PHP twin's JSON: `{ceremonyId, publicKey: {challenge, rpId, timeout, userVerification,
/// allowCredentials}}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOptions {
    /// The ceremony id: post it back with the response.
    pub ceremony_id: String,
    /// The relying party id.
    pub rp_id: String,
    /// The base64url challenge.
    pub challenge: String,
    /// The timeout in milliseconds.
    pub timeout_ms: i64,
    /// User verification.
    pub user_verification: UserVerification,
    /// The credentials the user may sign in with (empty: any discoverable credential).
    pub allow_credentials: Vec<CredentialDescriptor>,
}

struct RequestPublicKey<'a>(&'a RequestOptions);

impl Serialize for RequestPublicKey<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let options = self.0;
        let mut map = serializer.serialize_map(Some(5))?;
        map.serialize_entry("challenge", &options.challenge)?;
        map.serialize_entry("rpId", &options.rp_id)?;
        map.serialize_entry("timeout", &options.timeout_ms)?;
        map.serialize_entry("userVerification", &options.user_verification)?;
        map.serialize_entry("allowCredentials", &options.allow_credentials)?;
        map.end()
    }
}

impl Serialize for RequestOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("ceremonyId", &self.ceremony_id)?;
        map.serialize_entry("publicKey", &RequestPublicKey(self))?;
        map.end()
    }
}

impl CreationOptions {
    /// The options as JSON.
    pub fn to_value(&self) -> serde_json::Value {
        json!(self)
    }
}

impl RequestOptions {
    /// The options as JSON.
    pub fn to_value(&self) -> serde_json::Value {
        json!(self)
    }
}

struct Param {
    alg: i64,
}

impl Serialize for Param {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("type", "public-key")?;
        map.serialize_entry("alg", &self.alg)?;
        map.end()
    }
}

/// String pairs, serialized in order.
struct Ordered<'a>(&'a [(&'a str, &'a String)]);

impl Serialize for Ordered<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}
