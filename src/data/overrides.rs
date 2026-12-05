use crate::enums::{AttestationConveyance, AuthenticatorAttachment, ResidentKey, UserVerification};

/// Per-ceremony changes to the configured registration options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegistrationOptionsOverrides {
    /// User verification.
    pub user_verification: Option<UserVerification>,
    /// Attestation conveyance.
    pub attestation: Option<AttestationConveyance>,
    /// Timeout in milliseconds.
    pub timeout_ms: Option<i64>,
    /// Resident keys.
    pub resident_key: Option<ResidentKey>,
    /// Which authenticators may take part (none by default).
    pub authenticator_attachment: Option<AuthenticatorAttachment>,
}

impl RegistrationOptionsOverrides {
    /// No overrides.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks for `user_verification`.
    #[must_use]
    pub fn user_verification(mut self, user_verification: UserVerification) -> Self {
        self.user_verification = Some(user_verification);
        self
    }

    /// Asks for `attestation`.
    #[must_use]
    pub fn attestation(mut self, attestation: AttestationConveyance) -> Self {
        self.attestation = Some(attestation);
        self
    }

    /// Times out after `timeout_ms`.
    #[must_use]
    pub fn timeout_ms(mut self, timeout_ms: i64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    /// Asks for `resident_key`.
    #[must_use]
    pub fn resident_key(mut self, resident_key: ResidentKey) -> Self {
        self.resident_key = Some(resident_key);
        self
    }

    /// Restricts the ceremony to `attachment`.
    #[must_use]
    pub fn authenticator_attachment(mut self, attachment: AuthenticatorAttachment) -> Self {
        self.authenticator_attachment = Some(attachment);
        self
    }
}

/// Per-ceremony changes to the configured sign-in options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthenticationOptionsOverrides {
    /// User verification.
    pub user_verification: Option<UserVerification>,
    /// Timeout in milliseconds.
    pub timeout_ms: Option<i64>,
}

impl AuthenticationOptionsOverrides {
    /// No overrides.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks for `user_verification`.
    #[must_use]
    pub fn user_verification(mut self, user_verification: UserVerification) -> Self {
        self.user_verification = Some(user_verification);
        self
    }

    /// Times out after `timeout_ms`.
    #[must_use]
    pub fn timeout_ms(mut self, timeout_ms: i64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }
}
