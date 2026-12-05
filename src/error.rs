//! The package's errors (the PHP `PasskeyException` family): one variant per PHP class, each
//! with the PHP twin's translated message (`passkeys::errors.*`).

use std::fmt;

use package_toolkit_for_rust_laravel::config::ConfigError;
use package_toolkit_for_rust_laravel::translation;

/// Everything a ceremony or the package can fail with.
///
/// A ceremony verdict (a bad signature, an unknown credential, an untrusted attestation …) is
/// `422`; a configuration or database problem is `500`. The message is the PHP twin's, in the
/// current locale. A lower layer's own, untranslated account of the failure is kept for logs in
/// [`reason`](Self::reason), never in the message.
#[derive(Debug, Clone, thiserror::Error, laravel::errors::Status)]
pub enum PasskeysError {
    /// The browser's payload (client data, encodings, the attestation object's shape) is unusable.
    #[error("{0}")]
    #[status(422)]
    InvalidClientData(ClientDataProblem),

    /// The authenticator data is malformed or asserts the wrong flags.
    #[error("{0}")]
    #[status(422)]
    InvalidAuthenticatorData(AuthenticatorDataProblem),

    /// The challenge doesn't belong to this ceremony.
    #[error("{0}")]
    #[status(422)]
    ChallengeMismatch(ChallengeProblem),

    /// The challenge expired, was already used, or never existed.
    #[error("{}", line("challenge_expired", &[]))]
    #[status(422)]
    ChallengeExpired,

    /// The ceremony ran on an origin the relying party doesn't accept.
    #[error("{0}")]
    #[status(422)]
    OriginMismatch(OriginProblem),

    /// The authenticator data is for another relying party.
    #[error("{}", line("rp_id_mismatch", &[]))]
    #[status(422)]
    RpIdMismatch,

    /// The assertion signature doesn't verify under the stored key.
    #[error("{}", line("signature_invalid", &[]))]
    #[status(422)]
    SignatureInvalid,

    /// The signature counter didn't advance and the policy is `reject`.
    #[error("{} ({received} <= {stored})", line("sign_count_regression", &[]))]
    #[status(422)]
    SignCountRegression {
        /// The stored counter.
        stored: i64,
        /// The counter the authenticator sent.
        received: i64,
    },

    /// The credential's algorithm isn't one the relying party accepts.
    #[error("{0}")]
    #[status(422)]
    UnsupportedAlgorithm(AlgorithmProblem),

    /// The credential id is already registered (revoked ones included).
    #[error("{}", line("credential_already_registered", &[]))]
    #[status(422)]
    CredentialAlreadyRegistered,

    /// No usable passkey matches: unknown, revoked, owned by someone else, bound to another
    /// ceremony, or its owner is gone. One message for all, so a probe learns nothing.
    #[error("{}", line("credential_not_found", &[]))]
    #[status(422)]
    CredentialNotFound,

    /// CBOR bytes are malformed.
    #[error("{}", line("malformed_cbor", &[]))]
    #[status(422)]
    MalformedCbor {
        /// The decoder's own account, for logs.
        reason: String,
    },

    /// A COSE public key can't be read.
    #[error("{}", line("invalid_cose_key", &[]))]
    #[status(422)]
    InvalidCoseKey {
        /// The crypto layer's own account, for logs.
        reason: String,
    },

    /// User verification was required but the authenticator didn't perform it.
    #[error("{}", line("user_verification_required", &[]))]
    #[status(422)]
    UserVerificationRequired,

    /// The package is misconfigured.
    #[error("{0}")]
    #[status(500)]
    InvalidConfiguration(ConfigurationProblem),

    /// The attestation statement is malformed or doesn't verify.
    #[error("{0}")]
    #[status(422)]
    InvalidAttestation(AttestationProblem),

    /// The trust ladder needs an attestation and the statement proves nothing.
    #[error("{}", statement_missing(.trust, .format))]
    #[status(422)]
    AttestationRequired {
        /// The configured trust (`self` or `basic`).
        trust: String,
        /// The statement's format.
        format: String,
    },

    /// The attestation verified but isn't trusted (anchors, dates, CA constraints, AAGUIDs).
    #[error("{0}")]
    #[status(422)]
    AttestationUntrusted(UntrustedProblem),

    /// No verifier is registered for the statement's format.
    #[error("{}", unsupported_format(.format, .supported))]
    #[status(422)]
    UnsupportedAttestationFormat {
        /// The statement's format.
        format: String,
        /// The registered formats.
        supported: Vec<String>,
    },

    /// A database or framework failure.
    #[error("{0}")]
    Framework(laravel::Error),
}

impl PasskeysError {
    /// The PHP twin's exception class name (`CredentialNotFound`, `InvalidAttestation`, …).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::InvalidClientData(_) => "InvalidClientData",
            Self::InvalidAuthenticatorData(_) => "InvalidAuthenticatorData",
            Self::ChallengeMismatch(_) => "ChallengeMismatch",
            Self::ChallengeExpired => "ChallengeExpired",
            Self::OriginMismatch(_) => "OriginMismatch",
            Self::RpIdMismatch => "RpIdMismatch",
            Self::SignatureInvalid => "SignatureInvalid",
            Self::SignCountRegression { .. } => "SignCountRegression",
            Self::UnsupportedAlgorithm(_) => "UnsupportedAlgorithm",
            Self::CredentialAlreadyRegistered => "CredentialAlreadyRegistered",
            Self::CredentialNotFound => "CredentialNotFound",
            Self::MalformedCbor { .. } => "MalformedCbor",
            Self::InvalidCoseKey { .. } => "InvalidCoseKey",
            Self::UserVerificationRequired => "UserVerificationRequired",
            Self::InvalidConfiguration(_) => "InvalidConfiguration",
            Self::InvalidAttestation(_) => "InvalidAttestation",
            Self::AttestationRequired { .. } => "AttestationRequired",
            Self::AttestationUntrusted(_) => "AttestationUntrusted",
            Self::UnsupportedAttestationFormat { .. } => "UnsupportedAttestationFormat",
            Self::Framework(_) => "Framework",
        }
    }

    /// A lower layer's own, untranslated account of the failure (the PHP `context()['reason']`),
    /// for logs. Never shown to a user.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::MalformedCbor { reason }
            | Self::InvalidCoseKey { reason }
            | Self::InvalidAuthenticatorData(AuthenticatorDataProblem::Malformed { reason })
            | Self::UnsupportedAlgorithm(AlgorithmProblem::Crypto { reason }) => Some(reason),
            _ => None,
        }
    }

    /// The error as it is, when a framework error wraps one.
    #[must_use]
    pub fn lift(error: laravel::Error) -> Self {
        error.downcast_ref::<Self>().cloned().unwrap_or(Self::Framework(error))
    }
}

impl From<laravel::Error> for PasskeysError {
    fn from(error: laravel::Error) -> Self {
        Self::lift(error)
    }
}

impl From<ConfigError> for PasskeysError {
    fn from(error: ConfigError) -> Self {
        Self::InvalidConfiguration(ConfigurationProblem::Setting(error))
    }
}

impl From<ClientDataProblem> for PasskeysError {
    fn from(problem: ClientDataProblem) -> Self {
        Self::InvalidClientData(problem)
    }
}

impl From<AuthenticatorDataProblem> for PasskeysError {
    fn from(problem: AuthenticatorDataProblem) -> Self {
        Self::InvalidAuthenticatorData(problem)
    }
}

impl From<ChallengeProblem> for PasskeysError {
    fn from(problem: ChallengeProblem) -> Self {
        Self::ChallengeMismatch(problem)
    }
}

impl From<OriginProblem> for PasskeysError {
    fn from(problem: OriginProblem) -> Self {
        Self::OriginMismatch(problem)
    }
}

impl From<AlgorithmProblem> for PasskeysError {
    fn from(problem: AlgorithmProblem) -> Self {
        Self::UnsupportedAlgorithm(problem)
    }
}

impl From<ConfigurationProblem> for PasskeysError {
    fn from(problem: ConfigurationProblem) -> Self {
        Self::InvalidConfiguration(problem)
    }
}

impl From<AttestationProblem> for PasskeysError {
    fn from(problem: AttestationProblem) -> Self {
        Self::InvalidAttestation(problem)
    }
}

impl From<UntrustedProblem> for PasskeysError {
    fn from(problem: UntrustedProblem) -> Self {
        Self::AttestationUntrusted(problem)
    }
}

/// Why the browser's payload is unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientDataProblem {
    /// A missing or mistyped member, a bad encoding, or an attestation object of the wrong shape.
    Malformed,
    /// `clientDataJSON.type` isn't the ceremony's (`webauthn.create` / `webauthn.get`).
    WrongType(String),
}

impl fmt::Display for ClientDataProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => formatter.write_str(&line("invalid_client_data", &[])),
            Self::WrongType(expected) => write!(formatter, "{} ({expected})", line("invalid_client_data", &[])),
        }
    }
}

/// What is wrong with the authenticator data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticatorDataProblem {
    /// The bytes don't parse.
    Malformed {
        /// The parser's own account, for logs.
        reason: String,
    },
    /// UP is not set.
    UserPresenceMissing,
    /// BS is set without BE.
    BackupStateInconsistent,
    /// BE differs from the one the credential was registered with.
    BackupEligibilityChanged,
    /// A registration without attested credential data.
    AttestedDataMissing,
    /// A credential id over 1023 bytes.
    CredentialIdTooLong,
}

impl fmt::Display for AuthenticatorDataProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&line(
            match self {
                Self::Malformed { .. } => "invalid_authenticator_data",
                Self::UserPresenceMissing => "user_presence_missing",
                Self::BackupStateInconsistent => "backup_state_inconsistent",
                Self::BackupEligibilityChanged => "backup_eligibility_changed",
                Self::AttestedDataMissing => "attested_data_missing",
                Self::CredentialIdTooLong => "credential_id_too_long",
            },
            &[],
        ))
    }
}

/// How the challenge doesn't match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeProblem {
    /// The signed challenge isn't the issued one.
    Challenge,
    /// The challenge was issued for another user.
    UserHandle,
    /// The challenge was issued for the other ceremony.
    CeremonyType,
}

impl fmt::Display for ChallengeProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&line(
            match self {
                Self::Challenge => "challenge_mismatch",
                Self::UserHandle => "challenge_user_mismatch",
                Self::CeremonyType => "challenge_ceremony_type",
            },
            &[],
        ))
    }
}

/// How the origin is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginProblem {
    /// Not one of the configured origins.
    NotAllowed,
    /// A cross-origin ceremony while those are off.
    CrossOrigin,
}

impl fmt::Display for OriginProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&line(
            match self {
                Self::NotAllowed => "origin_mismatch",
                Self::CrossOrigin => "cross_origin_forbidden",
            },
            &[],
        ))
    }
}

/// Why an algorithm is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgorithmProblem {
    /// A COSE algorithm the relying party didn't offer.
    Id(i64),
    /// The crypto layer refused the key's algorithm, type or curve.
    Crypto {
        /// The crypto layer's own account, for logs.
        reason: String,
    },
}

impl fmt::Display for AlgorithmProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => write!(formatter, "{} ({id})", line("unsupported_algorithm", &[])),
            Self::Crypto { .. } => formatter.write_str(&line("unsupported_algorithm", &[])),
        }
    }
}

/// What is misconfigured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigurationProblem {
    /// `PASSKEYS_RP_ID` is unset and `APP_URL` has no host.
    MissingRpId,
    /// `PASSKEYS_ORIGINS` is empty.
    EmptyOrigins,
    /// A configured COSE algorithm outside ES256, RS256 and `EdDSA`.
    UnsupportedAlgorithm(i64),
    /// A trust tier above `ignore` while conveyance is `none`.
    ConveyanceMismatch {
        /// The configured trust.
        trust: String,
    },
    /// The clock skew is outside 0–3600 seconds.
    InvalidClockSkew {
        /// The configured value.
        seconds: String,
        /// The maximum.
        max: i64,
    },
    /// A trust-anchor file can't be read or holds no PEM certificate.
    UnreadableAnchor {
        /// The format it is configured for.
        format: String,
        /// The path.
        path: String,
    },
    /// A value of the wrong shape.
    InvalidValue {
        /// The `passkeys.*` key.
        key: String,
        /// The expectation code (`list_of_non_empty_strings`, …).
        expected: String,
        /// The value, quoted, or its type.
        given: String,
    },
    /// An environment variable holds a value the package can't use.
    Setting(ConfigError),
}

impl fmt::Display for ConfigurationProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MissingRpId => line("missing_rp_id", &[]),
            Self::EmptyOrigins => line("empty_origins", &[]),
            Self::UnsupportedAlgorithm(alg) => line("unsupported_configured_algorithm", &[("alg", &alg.to_string())]),
            Self::ConveyanceMismatch { trust } => line("attestation_conveyance_mismatch", &[("trust", trust)]),
            Self::InvalidClockSkew { seconds, max } => line(
                "attestation_invalid_clock_skew",
                &[("seconds", seconds), ("max", &max.to_string())],
            ),
            Self::UnreadableAnchor { format, path } => {
                line("attestation_unreadable_anchor", &[("format", format), ("path", path)])
            }
            Self::InvalidValue { key, expected, given } => line(
                "invalid_config_value",
                &[
                    ("key", key),
                    ("expected", &fragment("config_expectations", expected, &[])),
                    ("given", given),
                ],
            ),
            Self::Setting(error) => error.to_string(),
        };
        formatter.write_str(&message)
    }
}

/// Why an attestation statement is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationProblem {
    /// The statement's shape is wrong. `reason` is a code under
    /// `passkeys::errors.attestation_malformed_reasons` (translated), or a host verifier's own
    /// wording (kept verbatim).
    MalformedStatement {
        /// The format.
        format: String,
        /// The reason code or text.
        reason: String,
    },
    /// The statement's signature doesn't verify.
    SignatureMismatch {
        /// The format.
        format: String,
    },
    /// The statement claims another algorithm than its signing key's.
    AlgorithmMismatch {
        /// The format.
        format: String,
        /// The claimed COSE algorithm.
        claimed: i64,
        /// The key's COSE algorithm.
        actual: i64,
    },
    /// The certificate's AAGUID extension isn't the authenticator data's AAGUID.
    AaguidMismatch,
    /// The certificate certifies another key than the credential's.
    CredentialKeyMismatch {
        /// The format.
        format: String,
    },
    /// Apple's nonce isn't this ceremony's.
    AppleNonceMismatch,
    /// The certificate breaks a WebAuthn requirement. `requirement` is a code under
    /// `passkeys::errors.attestation_certificate_requirements`, or verbatim text.
    CertificateRequirement {
        /// The format.
        format: String,
        /// The requirement code or text.
        requirement: String,
    },
    /// ECDAA, which WebAuthn Level 3 removed.
    EcdaaUnsupported {
        /// The format.
        format: String,
    },
}

impl fmt::Display for AttestationProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MalformedStatement { format, reason } => line(
                "attestation_malformed_statement",
                &[
                    ("format", format),
                    ("reason", &fragment("attestation_malformed_reasons", reason, &[])),
                ],
            ),
            Self::SignatureMismatch { format } => line("attestation_signature_mismatch", &[("format", format)]),
            Self::AlgorithmMismatch {
                format,
                claimed,
                actual,
            } => line(
                "attestation_algorithm_mismatch",
                &[
                    ("format", format),
                    ("claimed", &claimed.to_string()),
                    ("actual", &actual.to_string()),
                ],
            ),
            Self::AaguidMismatch => line("attestation_aaguid_mismatch", &[]),
            Self::CredentialKeyMismatch { format } => {
                line("attestation_credential_key_mismatch", &[("format", format)])
            }
            Self::AppleNonceMismatch => line("attestation_apple_nonce_mismatch", &[]),
            Self::CertificateRequirement { format, requirement } => line(
                "attestation_certificate_requirement",
                &[
                    ("format", format),
                    (
                        "requirement",
                        &fragment("attestation_certificate_requirements", requirement, &[]),
                    ),
                ],
            ),
            Self::EcdaaUnsupported { format } => line("attestation_ecdaa_unsupported", &[("format", format)]),
        };
        formatter.write_str(&message)
    }
}

/// Why a verified attestation isn't trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UntrustedProblem {
    /// The chain's root isn't among the anchors.
    RootNotAnchored {
        /// The format.
        format: String,
        /// The root's subject.
        subject: String,
        /// The root's SHA-256 fingerprint (hex).
        fingerprint: String,
        /// The root's issuer.
        issuer: String,
    },
    /// No anchors are configured for the format.
    NoAnchors {
        /// The format.
        format: String,
        /// The root's issuer.
        issuer: String,
    },
    /// `basic` refuses self-attestation.
    SelfAttestationRejected {
        /// The format.
        format: String,
    },
    /// A certificate isn't signed by the one above it.
    ChainNotLinked {
        /// The format.
        format: String,
    },
    /// A certificate that signed another isn't a CA.
    IssuerNotCa {
        /// The format.
        format: String,
        /// The issuer's subject.
        subject: String,
    },
    /// More intermediates than an issuer's `pathLenConstraint` allows.
    PathLengthExceeded {
        /// The format.
        format: String,
        /// The issuer's subject.
        subject: String,
        /// The constraint.
        limit: i64,
    },
    /// A certificate expired.
    CertificateExpired {
        /// Its subject.
        subject: String,
        /// Its `notAfter`, ISO 8601 UTC.
        not_after: String,
        /// The clock skew in seconds.
        leeway: i64,
    },
    /// A certificate isn't valid yet.
    CertificateNotYetValid {
        /// Its subject.
        subject: String,
        /// Its `notBefore`, ISO 8601 UTC.
        not_before: String,
        /// The clock skew in seconds.
        leeway: i64,
    },
    /// The AAGUID isn't in the allow-list (`None`: the authenticator sent none).
    AaguidNotAllowed {
        /// The AAGUID.
        aaguid: Option<String>,
    },
}

impl fmt::Display for UntrustedProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::RootNotAnchored {
                format,
                subject,
                fingerprint,
                issuer,
            } => line(
                "attestation_root_not_anchored",
                &[
                    ("format", format),
                    ("subject", subject),
                    ("fingerprint", fingerprint.get(..16).unwrap_or(fingerprint)),
                    ("issuer", issuer),
                ],
            ),
            Self::NoAnchors { format, issuer } => {
                line("attestation_no_anchors", &[("format", format), ("issuer", issuer)])
            }
            Self::SelfAttestationRejected { format } => line("attestation_self_rejected", &[("format", format)]),
            Self::ChainNotLinked { format } => line("attestation_chain_not_linked", &[("format", format)]),
            Self::IssuerNotCa { format, subject } => {
                line("attestation_issuer_not_ca", &[("format", format), ("subject", subject)])
            }
            Self::PathLengthExceeded { format, subject, limit } => line(
                "attestation_path_length_exceeded",
                &[("format", format), ("subject", subject), ("limit", &limit.to_string())],
            ),
            Self::CertificateExpired {
                subject,
                not_after,
                leeway,
            } => line(
                "attestation_certificate_expired",
                &[
                    ("subject", subject),
                    ("not_after", not_after),
                    ("leeway", &leeway.to_string()),
                ],
            ),
            Self::CertificateNotYetValid {
                subject,
                not_before,
                leeway,
            } => line(
                "attestation_certificate_not_yet_valid",
                &[
                    ("subject", subject),
                    ("not_before", not_before),
                    ("leeway", &leeway.to_string()),
                ],
            ),
            Self::AaguidNotAllowed { aaguid } => line(
                "attestation_aaguid_not_allowed",
                &[("aaguid", aaguid.as_deref().unwrap_or("(none)"))],
            ),
        };
        formatter.write_str(&message)
    }
}

/// The package's result.
pub type Result<T, E = PasskeysError> = std::result::Result<T, E>;

fn statement_missing(trust: &str, format: &str) -> String {
    line("attestation_statement_missing", &[("trust", trust), ("format", format)])
}

fn unsupported_format(format: &str, supported: &[String]) -> String {
    line(
        "unsupported_attestation_format",
        &[("format", format), ("supported", &supported.join(", "))],
    )
}

/// A line of `passkeys::errors`, in the current locale.
pub(crate) fn line(key: &str, replace: &[(&str, &str)]) -> String {
    translation::trans_with(&format!("passkeys::errors.{key}"), replace)
}

/// A message fragment the package owns (`errors.<group>.<code>`), in the current locale. Anything
/// that isn't one of those codes (a host verifier's own wording) is kept verbatim.
fn fragment(group: &str, code: &str, replace: &[(&str, &str)]) -> String {
    let is_code = code.bytes().next().is_some_and(|first| first.is_ascii_lowercase())
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    let key = format!("passkeys::errors.{group}.{code}");
    if !is_code || !translation::has(&key) {
        return code.to_owned();
    }
    translation::trans_with(&key, replace)
}
