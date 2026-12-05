//! Attestation: the statement verifiers (`none`, `packed`, `apple`), the registry hosts extend,
//! and the trust ladder (`PASSKEYS_ATTESTATION_TRUST`) every registration passes.

mod anchors;
mod apple;
mod extensions;
mod gate;
mod keys_match;
mod none;
mod packed;

use std::fmt;
use std::sync::Arc;

use crypto_for_rust_laravel::cose::AuthenticatorData;
use crypto_for_rust_laravel::x509::Chain;

pub use anchors::AttestationAnchors;
pub use apple::AppleAttestation;
pub use extensions::CertificateExtensions;
pub use gate::AttestationGate;
pub use keys_match::keys_match;
pub use none::NoneAttestation;
pub use packed::PackedAttestation;

use crate::data::AttestationObject;
use crate::enums::AttestationType;
use crate::error::Result;

/// What a verified statement proves.
#[derive(Debug, Clone)]
pub struct AttestationResult {
    /// The statement format.
    pub format: String,
    /// The attestation type.
    pub type_: AttestationType,
    /// The certificate chain, leaf first (`None`: no chain, as in self-attestation).
    pub trust_path: Option<Chain>,
}

impl AttestationResult {
    /// A statement that proves nothing.
    pub fn none(format: impl Into<String>) -> Self {
        Self {
            format: format.into(),
            type_: AttestationType::None,
            trust_path: None,
        }
    }

    /// Self-attestation: signed by the credential key itself.
    pub fn self_attested(format: impl Into<String>) -> Self {
        Self {
            format: format.into(),
            type_: AttestationType::SelfAttested,
            trust_path: None,
        }
    }

    /// A statement backed by `trust_path`.
    pub fn chained(format: impl Into<String>, type_: AttestationType, trust_path: Chain) -> Self {
        Self {
            format: format.into(),
            type_,
            trust_path: Some(trust_path),
        }
    }
}

/// Verifies one attestation statement format (the PHP `AttestationVerifier`). Register a host
/// format with `PasskeysServiceProvider::new().attestation_format("tpm", MyTpm)`.
pub trait AttestationFormat: Send + Sync {
    /// Verifies the statement over `authenticatorData ‖ client_data_hash`.
    ///
    /// # Errors
    ///
    /// A malformed or unverifiable statement.
    fn verify(
        &self,
        attestation: &AttestationObject,
        authenticator_data: &AuthenticatorData,
        client_data_hash: &[u8],
    ) -> Result<AttestationResult>;
}

/// The registered statement verifiers, by format, in registration order.
#[derive(Clone)]
pub struct AttestationFormats {
    entries: Vec<(String, Arc<dyn AttestationFormat>)>,
}

impl fmt::Debug for AttestationFormats {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttestationFormats")
            .field("formats", &self.formats())
            .finish()
    }
}

impl Default for AttestationFormats {
    fn default() -> Self {
        let mut formats = Self::empty();
        formats.register("none", NoneAttestation);
        formats.register("packed", PackedAttestation);
        formats.register("apple", AppleAttestation);
        formats
    }
}

impl AttestationFormats {
    /// No verifiers at all.
    pub fn empty() -> Self {
        Self { entries: Vec::new() }
    }

    /// Registers (or replaces) the verifier of `format`.
    pub fn register(&mut self, format: impl Into<String>, verifier: impl AttestationFormat + 'static) {
        let format = format.into();
        let verifier: Arc<dyn AttestationFormat> = Arc::new(verifier);
        match self.entries.iter_mut().find(|(name, _)| *name == format) {
            Some(entry) => entry.1 = verifier,
            None => self.entries.push((format, verifier)),
        }
    }

    /// The verifier of `format`.
    pub fn get(&self, format: &str) -> Option<Arc<dyn AttestationFormat>> {
        self.entries
            .iter()
            .find(|(name, _)| name == format)
            .map(|(_, verifier)| Arc::clone(verifier))
    }

    /// The registered formats, in order.
    pub fn formats(&self) -> Vec<String> {
        self.entries.iter().map(|(name, _)| name.clone()).collect()
    }
}
