use crypto_for_rust_laravel::cose::AuthenticatorData;

use super::{AttestationFormat, AttestationResult};
use crate::data::AttestationObject;
use crate::error::{AttestationProblem, Result};

/// The `none` format: an empty statement that proves nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoneAttestation;

impl AttestationFormat for NoneAttestation {
    fn verify(&self, attestation: &AttestationObject, _: &AuthenticatorData, _: &[u8]) -> Result<AttestationResult> {
        if !attestation.statement.is_empty() {
            return Err(AttestationProblem::MalformedStatement {
                format: "none".to_owned(),
                reason: "none_statement_not_empty".to_owned(),
            }
            .into());
        }
        Ok(AttestationResult::none(attestation.format.clone()))
    }
}
