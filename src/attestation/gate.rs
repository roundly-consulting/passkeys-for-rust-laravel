use std::sync::Arc;
use std::time::Duration;

use crypto_for_rust_laravel::cose::AuthenticatorData;
use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::x509::{Certificate, Chain};

use super::anchors::AttestationAnchors;
use super::extensions::CertificateExtensions;
use super::{AttestationFormats, AttestationResult};
use crate::config::PasskeySettings;
use crate::data::AttestationObject;
use crate::enums::{AttestationTrust, AttestationType};
use crate::error::{PasskeysError, Result, UntrustedProblem};
use crate::support::aaguid;

/// The trust ladder every registration's attestation passes (the PHP `AttestationGate`).
///
/// - `ignore` (without `PASSKEYS_REJECT_UNKNOWN_FMT`): nothing is verified, only the AAGUID
///   allow-list applies.
/// - otherwise the format's verifier must exist and pass; then `self` refuses statements that
///   prove nothing and checks any chain's links, CA constraints and dates, and `basic` also
///   refuses self-attestation and requires the chain to end in a configured anchor.
#[derive(Debug, Clone)]
pub struct AttestationGate {
    formats: Arc<AttestationFormats>,
    settings: PasskeySettings,
}

impl AttestationGate {
    /// A gate over `formats` under `settings`.
    pub fn new(formats: Arc<AttestationFormats>, settings: PasskeySettings) -> Self {
        Self { formats, settings }
    }

    /// Verifies the attestation of a registration.
    ///
    /// # Errors
    ///
    /// An unknown format, a statement that doesn't verify, one the trust ladder refuses, an
    /// AAGUID outside the allow-list, or an unreadable anchor file.
    pub async fn verify(
        &self,
        attestation: &AttestationObject,
        authenticator_data: &AuthenticatorData,
        client_data_hash: &[u8],
    ) -> Result<AttestationResult> {
        let format = attestation.format.as_str();
        let trust = self.settings.attestation_trust;
        if trust == AttestationTrust::Ignore && !self.settings.reject_unknown_fmt {
            self.assert_aaguid_allowed(authenticator_data)?;
            return Ok(AttestationResult::none(format));
        }

        let verifier = self
            .formats
            .get(format)
            .ok_or_else(|| PasskeysError::UnsupportedAttestationFormat {
                format: format.to_owned(),
                supported: self.formats.formats(),
            })?;
        let result = verifier.verify(attestation, authenticator_data, client_data_hash)?;
        if trust != AttestationTrust::Ignore {
            self.apply_ladder(&result, trust, format).await?;
        }
        self.assert_aaguid_allowed(authenticator_data)?;
        Ok(result)
    }

    async fn apply_ladder(&self, result: &AttestationResult, trust: AttestationTrust, format: &str) -> Result<()> {
        if result.type_ == AttestationType::None {
            return Err(PasskeysError::AttestationRequired {
                trust: trust.as_str().to_owned(),
                format: format.to_owned(),
            });
        }
        let Some(path) = &result.trust_path else {
            if trust == AttestationTrust::Basic {
                return Err(UntrustedProblem::SelfAttestationRejected {
                    format: format.to_owned(),
                }
                .into());
            }
            return Ok(());
        };
        self.assert_sound_chain(path, format)?;
        if trust == AttestationTrust::Basic {
            self.assert_anchored(path, format).await?;
        }
        Ok(())
    }

    fn assert_sound_chain(&self, path: &Chain, format: &str) -> Result<()> {
        if path.len() > 1 && !path.is_linked() {
            return Err(UntrustedProblem::ChainNotLinked {
                format: format.to_owned(),
            }
            .into());
        }
        for (below, issuer) in path.certificates().iter().skip(1).enumerate() {
            assert_may_issue(issuer, below, format)?;
        }
        let leeway = self.settings.attestation_clock_skew;
        let span = Duration::from_secs(u64::try_from(leeway).unwrap_or(0));
        for certificate in path {
            let subject = certificate.subject().to_string();
            if certificate.is_expired_at(None, span) {
                return Err(UntrustedProblem::CertificateExpired {
                    subject,
                    not_after: certificate.not_after().to_string(),
                    leeway,
                }
                .into());
            }
            if certificate.is_not_yet_valid_at(None, span) {
                return Err(UntrustedProblem::CertificateNotYetValid {
                    subject,
                    not_before: certificate.not_before().to_string(),
                    leeway,
                }
                .into());
            }
        }
        Ok(())
    }

    async fn assert_anchored(&self, path: &Chain, format: &str) -> Result<()> {
        let root = path.root();
        let anchors = AttestationAnchors::load(&self.settings, format).await?;
        if anchors.certificates().is_empty() {
            return Err(UntrustedProblem::NoAnchors {
                format: format.to_owned(),
                issuer: root.issuer().to_string(),
            }
            .into());
        }
        if let Some(anchor) = anchors.anchor_for(path) {
            if !anchor.equals(root) {
                assert_may_issue(anchor, path.len() - 1, format)?;
            }
            return Ok(());
        }
        Err(UntrustedProblem::RootNotAnchored {
            format: format.to_owned(),
            subject: root.subject().to_string(),
            fingerprint: root.fingerprint(HashAlgorithm::Sha256),
            issuer: root.issuer().to_string(),
        }
        .into())
    }

    fn assert_aaguid_allowed(&self, authenticator_data: &AuthenticatorData) -> Result<()> {
        let allowed = &self.settings.allowed_aaguids;
        if allowed.is_empty() {
            return Ok(());
        }
        let aaguid = aaguid::format(authenticator_data.aaguid.as_ref().map(<[u8; 16]>::as_slice));
        match aaguid {
            Some(aaguid) if allowed.contains(&aaguid) => Ok(()),
            aaguid => Err(UntrustedProblem::AaguidNotAllowed { aaguid }.into()),
        }
    }
}

fn assert_may_issue(issuer: &Certificate, intermediates_below: usize, format: &str) -> Result<()> {
    if !CertificateExtensions.may_issue_certificates(issuer) {
        return Err(UntrustedProblem::IssuerNotCa {
            format: format.to_owned(),
            subject: issuer.subject().to_string(),
        }
        .into());
    }
    if let Some(limit) = CertificateExtensions.path_length_constraint(issuer)
        && i64::try_from(intermediates_below).unwrap_or(i64::MAX) > limit
    {
        return Err(UntrustedProblem::PathLengthExceeded {
            format: format.to_owned(),
            subject: issuer.subject().to_string(),
            limit,
        }
        .into());
    }
    Ok(())
}
