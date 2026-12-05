use crypto_for_rust_laravel::cose::{AuthenticatorData, CborValue};
use crypto_for_rust_laravel::hash::constant_time_equals;
use crypto_for_rust_laravel::signature::PublicKey;
use crypto_for_rust_laravel::x509::{Certificate, Chain};

use super::extensions::CertificateExtensions;
use super::{AttestationFormat, AttestationResult};
use crate::data::AttestationObject;
use crate::enums::AttestationType;
use crate::error::{AttestationProblem, AuthenticatorDataProblem, Result};
use crate::support::{cbor, credential_crypto};

const FORMAT: &str = "packed";
const ATTESTATION_SUBJECT_OU: &str = "Authenticator Attestation";

/// The `packed` format: self-attestation, or a chain whose leaf meets WebAuthn's certificate
/// requirements (§8.2.1). ECDAA, which WebAuthn Level 3 removed, is refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct PackedAttestation;

struct Statement {
    algorithm: i64,
    signature: Vec<u8>,
    x5c: Vec<Vec<u8>>,
}

impl AttestationFormat for PackedAttestation {
    fn verify(
        &self,
        attestation: &AttestationObject,
        authenticator_data: &AuthenticatorData,
        client_data_hash: &[u8],
    ) -> Result<AttestationResult> {
        let statement = statement(attestation)?;
        let signed_data = [attestation.authenticator_data.as_slice(), client_data_hash].concat();
        if statement.x5c.is_empty() {
            let Some(credential_key) = &authenticator_data.cose_key else {
                return Err(AuthenticatorDataProblem::AttestedDataMissing.into());
            };
            assert_algorithm(&statement, credential_key)?;
            assert_signature(credential_key, &signed_data, &statement.signature)?;
            return Ok(AttestationResult::self_attested(FORMAT));
        }

        let chain = chain(FORMAT, &statement.x5c)?;
        let leaf_key = chain
            .leaf()
            .public_key()
            .map_err(|_| malformed("certificate_key_unreadable"))?;
        assert_algorithm(&statement, &leaf_key)?;
        assert_signature(&leaf_key, &signed_data, &statement.signature)?;
        assert_certificate_requirements(chain.leaf())?;
        assert_aaguid_extension(chain.leaf(), authenticator_data)?;
        Ok(AttestationResult::chained(FORMAT, AttestationType::Basic, chain))
    }
}

fn statement(attestation: &AttestationObject) -> Result<Statement> {
    let entries = &attestation.statement;
    if cbor::has(entries, "ecdaaKeyId") {
        return Err(AttestationProblem::EcdaaUnsupported {
            format: FORMAT.to_owned(),
        }
        .into());
    }
    let Some(CborValue::Integer(algorithm)) = cbor::get(entries, "alg") else {
        return Err(malformed("alg_not_cose"));
    };
    let signature = cbor::get(entries, "sig")
        .and_then(cbor::string)
        .filter(|signature| !signature.is_empty())
        .ok_or_else(|| malformed("sig_not_bytes"))?;
    let x5c = match cbor::get(entries, "x5c") {
        None => Vec::new(),
        Some(x5c) => x5c_list(FORMAT, x5c)?,
    };
    Ok(Statement {
        algorithm: *algorithm,
        signature: signature.to_vec(),
        x5c,
    })
}

/// A non-empty array of non-empty strings (a map's values count, as in PHP).
pub(super) fn x5c_list(format: &str, x5c: &CborValue) -> Result<Vec<Vec<u8>>> {
    let items = cbor::values(x5c)
        .filter(|items| !items.is_empty())
        .ok_or_else(|| malformed_as(format, "x5c_not_list"))?;
    items
        .into_iter()
        .map(|item| {
            cbor::string(item)
                .filter(|certificate| !certificate.is_empty())
                .map(<[u8]>::to_vec)
                .ok_or_else(|| malformed_as(format, "x5c_entry_not_bytes"))
        })
        .collect()
}

/// The certificates of `x5c`, leaf first.
pub(super) fn chain(format: &str, x5c: &[Vec<u8>]) -> Result<Chain> {
    let certificates = x5c
        .iter()
        .map(|der| Certificate::from_der(der).map_err(|_| malformed_as(format, "x5c_entry_unreadable")))
        .collect::<Result<Vec<_>>>()?;
    Chain::new(certificates).map_err(|_| malformed_as(format, "x5c_too_long"))
}

fn assert_algorithm(statement: &Statement, key: &PublicKey) -> Result<()> {
    let actual = credential_crypto::cose_algorithm(key)?.id();
    if statement.algorithm != actual {
        return Err(AttestationProblem::AlgorithmMismatch {
            format: FORMAT.to_owned(),
            claimed: statement.algorithm,
            actual,
        }
        .into());
    }
    Ok(())
}

fn assert_signature(key: &PublicKey, signed_data: &[u8], signature: &[u8]) -> Result<()> {
    if !credential_crypto::verify(key, signed_data, signature) {
        return Err(AttestationProblem::SignatureMismatch {
            format: FORMAT.to_owned(),
        }
        .into());
    }
    Ok(())
}

fn assert_certificate_requirements(leaf: &Certificate) -> Result<()> {
    if leaf.version() != 3 {
        return Err(requirement("x509_v3"));
    }
    if leaf.subject().organizational_unit.as_deref() != Some(ATTESTATION_SUBJECT_OU) {
        return Err(requirement("subject_ou"));
    }
    if CertificateExtensions.is_certificate_authority(leaf) {
        return Err(requirement("not_ca"));
    }
    Ok(())
}

fn assert_aaguid_extension(leaf: &Certificate, authenticator_data: &AuthenticatorData) -> Result<()> {
    let certified = CertificateExtensions
        .fido_aaguid(leaf)
        .map_err(|_| malformed("aaguid_extension_not_octet_string"))?;
    let Some(certified) = certified else {
        return Ok(());
    };
    if CertificateExtensions.fido_aaguid_is_critical(leaf) {
        return Err(requirement("aaguid_extension_not_critical"));
    }
    let aaguid = authenticator_data.aaguid.map_or_else(Vec::new, Vec::from);
    if certified.len() != 16 || !constant_time_equals(&certified, &aaguid) {
        return Err(AttestationProblem::AaguidMismatch.into());
    }
    Ok(())
}

fn malformed(reason: &str) -> crate::error::PasskeysError {
    malformed_as(FORMAT, reason)
}

fn malformed_as(format: &str, reason: &str) -> crate::error::PasskeysError {
    AttestationProblem::MalformedStatement {
        format: format.to_owned(),
        reason: reason.to_owned(),
    }
    .into()
}

fn requirement(code: &str) -> crate::error::PasskeysError {
    AttestationProblem::CertificateRequirement {
        format: FORMAT.to_owned(),
        requirement: code.to_owned(),
    }
    .into()
}
