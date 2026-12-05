use crypto_for_rust_laravel::cose::AuthenticatorData;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm, constant_time_equals};

use super::extensions::CertificateExtensions;
use super::keys_match::keys_match;
use super::packed::{chain, x5c_list};
use super::{AttestationFormat, AttestationResult};
use crate::data::AttestationObject;
use crate::enums::AttestationType;
use crate::error::{AttestationProblem, AuthenticatorDataProblem, PasskeysError, Result};
use crate::support::cbor;

const FORMAT: &str = "apple";

/// Apple's anonymous attestation: the credential certificate certifies the credential key and a
/// nonce of this ceremony (`SHA-256(authenticatorData ‖ clientDataHash)`).
#[derive(Debug, Clone, Copy, Default)]
pub struct AppleAttestation;

impl AttestationFormat for AppleAttestation {
    fn verify(
        &self,
        attestation: &AttestationObject,
        authenticator_data: &AuthenticatorData,
        client_data_hash: &[u8],
    ) -> Result<AttestationResult> {
        let x5c = match cbor::get(&attestation.statement, "x5c") {
            Some(x5c) => x5c_list(FORMAT, x5c)?,
            None => return Err(malformed("x5c_not_list")),
        };
        let Some(credential_key) = &authenticator_data.cose_key else {
            return Err(AuthenticatorDataProblem::AttestedDataMissing.into());
        };
        let chain = chain(FORMAT, &x5c)?;
        let credential_certificate = chain.leaf();

        let certified = CertificateExtensions
            .apple_nonce(credential_certificate)
            .map_err(|_| malformed("apple_nonce_extension_malformed"))?
            .ok_or_else(|| {
                PasskeysError::from(AttestationProblem::CertificateRequirement {
                    format: FORMAT.to_owned(),
                    requirement: "apple_nonce_extension".to_owned(),
                })
            })?;
        let nonce = Digest::new(HashAlgorithm::Sha256)
            .raw([attestation.authenticator_data.as_slice(), client_data_hash].concat());
        if !constant_time_equals(&certified, &nonce) {
            return Err(AttestationProblem::AppleNonceMismatch.into());
        }

        let certified_key = credential_certificate
            .public_key()
            .map_err(|_| malformed("certificate_key_unreadable"))?;
        if !keys_match(&certified_key, credential_key) {
            return Err(AttestationProblem::CredentialKeyMismatch {
                format: FORMAT.to_owned(),
            }
            .into());
        }
        Ok(AttestationResult::chained(FORMAT, AttestationType::AnonCa, chain))
    }
}

fn malformed(reason: &str) -> PasskeysError {
    AttestationProblem::MalformedStatement {
        format: FORMAT.to_owned(),
        reason: reason.to_owned(),
    }
    .into()
}
