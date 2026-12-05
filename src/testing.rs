//! Test helpers for hosts (`features = ["testing"]`): a virtual authenticator that answers real
//! ceremonies, and the CBOR encoder it builds its payloads with.

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use crypto_for_rust_laravel::signature::ec_der;
use crypto_for_rust_laravel::signature::keys::EcKey;
use crypto_for_rust_laravel::signature::{Es, Signer};
use serde_json::json;

use crate::config::PasskeySettings;
use crate::data::{AuthenticationResponse, CreationOptions, RegistrationResponse, RequestOptions};
use crate::error::{PasskeysError, Result};

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_ATTESTED_DATA: u8 = 0x40;

/// A software ES256 authenticator: it registers with a `none` attestation and signs assertions
/// with a forward-moving counter, so a test can run the real ceremonies end to end.
#[derive(Debug, Clone)]
pub struct VirtualAuthenticator {
    key: EcKey,
    raw_credential_id: Vec<u8>,
    rp_id: Option<String>,
    origin: Option<String>,
    sign_count: u32,
    user_handle: Option<Vec<u8>>,
}

impl VirtualAuthenticator {
    /// A new authenticator with a fresh P-256 key and credential id. `rp_id` and `origin`
    /// override what it signs for (by default: the options' relying party, the first
    /// configured origin).
    ///
    /// # Errors
    ///
    /// When no key or random bytes can be made.
    pub fn es256(rp_id: Option<&str>, origin: Option<&str>) -> Result<Self> {
        Ok(Self {
            key: EcKey::generate("P-256").map_err(crypto)?,
            raw_credential_id: crypto_for_rust_laravel::random::bytes(32).map_err(crypto)?,
            rp_id: rp_id.map(str::to_owned),
            origin: origin.map(str::to_owned),
            sign_count: 0,
            user_handle: None,
        })
    }

    /// The credential id, base64url.
    pub fn credential_id(&self) -> String {
        base64url::encode(&self.raw_credential_id)
    }

    /// Answers a registration. A resident key remembers the user handle and returns it on every
    /// assertion (a discoverable credential).
    ///
    /// # Errors
    ///
    /// When the settings are invalid (no origin to sign for).
    pub fn register(&mut self, options: &CreationOptions, resident_key: bool) -> Result<RegistrationResponse> {
        self.user_handle = resident_key.then(|| options.user_handle.clone());
        let coordinates = self.key.coordinates();
        let cose_key = CborEncoder::map(&[
            (CborEncoder::uint(1), CborEncoder::uint(2)),
            (CborEncoder::uint(3), CborEncoder::nint(-7)),
            (CborEncoder::nint(-1), CborEncoder::uint(1)),
            (CborEncoder::nint(-2), CborEncoder::bstr(&coordinates.x)),
            (CborEncoder::nint(-3), CborEncoder::bstr(&coordinates.y)),
        ]);
        let id_length = u16::try_from(self.raw_credential_id.len()).unwrap_or(u16::MAX);
        let mut authenticator_data = self.authenticator_data(
            &options.rp_id,
            FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED_DATA,
            self.sign_count,
        );
        authenticator_data.extend_from_slice(&[0; 16]);
        authenticator_data.extend_from_slice(&id_length.to_be_bytes());
        authenticator_data.extend_from_slice(&self.raw_credential_id);
        authenticator_data.extend_from_slice(&cose_key);
        let attestation_object = CborEncoder::map(&[
            (CborEncoder::tstr("fmt"), CborEncoder::tstr("none")),
            (CborEncoder::tstr("attStmt"), CborEncoder::map(&[])),
            (CborEncoder::tstr("authData"), CborEncoder::bstr(&authenticator_data)),
        ]);
        Ok(RegistrationResponse {
            raw_id: self.raw_credential_id.clone(),
            client_data_json: self.client_data_json("webauthn.create", &options.challenge)?,
            attestation_object,
            transports: vec!["internal".to_owned()],
            ceremony_id: Some(options.ceremony_id.clone()),
        })
    }

    /// Answers a sign-in, with user verification when `user_verified`, and the counter at
    /// `sign_count` (by default one past the last).
    ///
    /// # Errors
    ///
    /// When the settings are invalid, or signing fails.
    pub fn assert(
        &mut self,
        options: &RequestOptions,
        user_verified: bool,
        sign_count: Option<u32>,
    ) -> Result<AuthenticationResponse> {
        self.sign_count = sign_count.unwrap_or_else(|| self.sign_count.saturating_add(1));
        let flags = FLAG_USER_PRESENT | if user_verified { FLAG_USER_VERIFIED } else { 0 };
        let authenticator_data = self.authenticator_data(&options.rp_id, flags, self.sign_count);
        let client_data_json = self.client_data_json("webauthn.get", &options.challenge)?;
        let signed = [
            authenticator_data.as_slice(),
            &Digest::new(HashAlgorithm::Sha256).raw(&client_data_json),
        ]
        .concat();
        let raw = Es::new(self.key.clone()).sign(&signed).map_err(crypto)?;
        let signature = ec_der::from_raw(&raw, self.key.coordinate_bytes()).map_err(crypto)?;
        Ok(AuthenticationResponse {
            raw_id: self.raw_credential_id.clone(),
            client_data_json,
            authenticator_data,
            signature,
            user_handle: self.user_handle.clone(),
            ceremony_id: Some(options.ceremony_id.clone()),
        })
    }

    fn authenticator_data(&self, options_rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
        let mut data = Digest::new(HashAlgorithm::Sha256).raw(self.rp_id.as_deref().unwrap_or(options_rp_id));
        data.push(flags);
        data.extend_from_slice(&sign_count.to_be_bytes());
        data
    }

    fn client_data_json(&self, type_: &str, challenge: &str) -> Result<Vec<u8>> {
        let origin = match &self.origin {
            Some(origin) => origin.clone(),
            None => PasskeySettings::current()?
                .require_origins()?
                .first()
                .cloned()
                .unwrap_or_default(),
        };
        Ok(json!({
            "type": type_,
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes())
    }
}

fn crypto(error: crypto_for_rust_laravel::CryptoError) -> PasskeysError {
    PasskeysError::Framework(error.into())
}

/// A minimal CBOR encoder for test payloads: definite lengths, shortest arguments.
#[derive(Debug, Clone, Copy, Default)]
pub struct CborEncoder;

impl CborEncoder {
    /// An unsigned integer.
    pub fn uint(value: u64) -> Vec<u8> {
        head(0, value)
    }

    /// A negative integer (`value` < 0).
    pub fn nint(value: i64) -> Vec<u8> {
        head(1, (-1 - value).unsigned_abs())
    }

    /// A byte string.
    pub fn bstr(bytes: &[u8]) -> Vec<u8> {
        [head(2, bytes.len() as u64), bytes.to_vec()].concat()
    }

    /// A text string.
    pub fn tstr(text: &str) -> Vec<u8> {
        [head(3, text.len() as u64), text.as_bytes().to_vec()].concat()
    }

    /// An array of encoded items.
    pub fn arr(items: &[Vec<u8>]) -> Vec<u8> {
        [head(4, items.len() as u64), items.concat()].concat()
    }

    /// A map of encoded key/value pairs, in the order given.
    pub fn map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut body = head(5, pairs.len() as u64);
        for (key, value) in pairs {
            body.extend_from_slice(key);
            body.extend_from_slice(value);
        }
        body
    }

    /// `true` or `false`.
    pub fn simple(value: bool) -> Vec<u8> {
        vec![(7 << 5) | if value { 21 } else { 20 }]
    }
}

#[allow(clippy::cast_possible_truncation, reason = "each arm checks the value fits")]
fn head(major: u8, value: u64) -> Vec<u8> {
    let prefix = major << 5;
    match value {
        0..24 => vec![prefix | value as u8],
        24..0x100 => vec![prefix | 0x18, value as u8],
        0x100..0x1_0000 => [vec![prefix | 0x19], (value as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..0x1_0000_0000 => [vec![prefix | 0x1A], (value as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![prefix | 0x1B], value.to_be_bytes().to_vec()].concat(),
    }
}
