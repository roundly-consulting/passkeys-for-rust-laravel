//! The boundary to the crypto layer (the PHP `CredentialCrypto`): every CBOR, COSE and signature
//! call goes through here, so its errors become the package's.

use crypto_for_rust_laravel::CryptoError;
use crypto_for_rust_laravel::codec::base64;
use crypto_for_rust_laravel::cose::{AuthenticatorData, CborDecoder, CborValue, CoseAlgorithm, CoseKey};
use crypto_for_rust_laravel::signature::{KeyVerifier, PublicKey};

use crate::data::AttestationObject;
use crate::error::{AlgorithmProblem, AuthenticatorDataProblem, PasskeysError, Result};

/// Decodes an attestation object.
///
/// # Errors
///
/// Malformed CBOR, or an object of the wrong shape.
pub fn attestation_object(bytes: &[u8]) -> Result<AttestationObject> {
    let decoded = CborDecoder.decode(bytes).map_err(malformed_cbor)?;
    AttestationObject::from_decoded(decoded)
}

/// Parses authenticator data.
///
/// # Errors
///
/// Malformed bytes, an unsupported credential key algorithm, or an unreadable key.
pub fn authenticator_data(bytes: &[u8]) -> Result<AuthenticatorData> {
    AuthenticatorData::parse(bytes).map_err(|error| {
        let reason = error.to_string();
        translate(
            error,
            PasskeysError::InvalidAuthenticatorData(AuthenticatorDataProblem::Malformed { reason }),
        )
    })
}

/// The stored credential key (padded base64 of its COSE bytes).
///
/// # Errors
///
/// [`PasskeysError::SignatureInvalid`] for bytes that aren't base64 or aren't a CBOR array or
/// map, and the crypto layer's refusal of the COSE key otherwise.
pub fn stored_public_key(public_key: &str) -> Result<PublicKey> {
    let cose = base64::decode(public_key).map_err(|_| PasskeysError::SignatureInvalid)?;
    let decoded = CborDecoder.decode(&cose).map_err(malformed_cbor)?;
    if !matches!(decoded, CborValue::Map(_) | CborValue::Array(_)) {
        return Err(PasskeysError::SignatureInvalid);
    }
    CoseKey::from_cbor(&cose).map_err(|error| {
        let reason = error.to_string();
        translate(error, PasskeysError::MalformedCbor { reason })
    })
}

/// Whether `signature` is valid for `signed_data` under `key` (ECDSA as DER or raw `r ‖ s`).
pub fn verify(key: &PublicKey, signed_data: &[u8], signature: &[u8]) -> bool {
    KeyVerifier.verify(key, signed_data, signature)
}

/// The COSE algorithm of a key.
///
/// # Errors
///
/// When the key's algorithm has no COSE identifier.
pub fn cose_algorithm(key: &PublicKey) -> Result<CoseAlgorithm> {
    let algorithm = key.algorithm();
    [
        CoseAlgorithm::ES256,
        CoseAlgorithm::EdDSA,
        CoseAlgorithm::ES384,
        CoseAlgorithm::ES512,
        CoseAlgorithm::RS256,
    ]
    .into_iter()
    .find(|candidate| candidate.to_signature_algorithm() == algorithm)
    .ok_or_else(|| {
        AlgorithmProblem::Crypto {
            reason: algorithm.as_str().to_owned(),
        }
        .into()
    })
}

/// The stored form of a credential key: padded base64 of its COSE bytes.
pub fn encode_public_key(cose: &[u8]) -> String {
    base64::encode(cose)
}

// A `map_err` callback receives the error by value.
#[allow(clippy::needless_pass_by_value)]
fn malformed_cbor(error: CryptoError) -> PasskeysError {
    PasskeysError::MalformedCbor {
        reason: error.to_string(),
    }
}

/// An algorithm refusal stays one, malformed CBOR becomes `default`, anything else is an
/// unreadable COSE key.
fn translate(error: CryptoError, default: PasskeysError) -> PasskeysError {
    match error {
        CryptoError::UnsupportedAlgorithm(_) => AlgorithmProblem::Crypto {
            reason: error.to_string(),
        }
        .into(),
        CryptoError::MalformedCbor(_) => default,
        other => PasskeysError::InvalidCoseKey {
            reason: other.to_string(),
        },
    }
}
