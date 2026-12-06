//! Messages in both languages, statuses and the log-only reasons.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::locale;
use passkeys_for_rust_laravel::{
    AlgorithmProblem, AttestationProblem, AuthenticatorDataProblem, ChallengeProblem, ClientDataProblem,
    ConfigurationProblem, OriginProblem, PasskeysError, UntrustedProblem,
};

// One entry per message line; splitting the list would only hide a missing one.
#[allow(clippy::too_many_lines)]
fn every_error() -> Vec<PasskeysError> {
    let format = || "packed".to_owned();
    vec![
        ClientDataProblem::Malformed.into(),
        ClientDataProblem::WrongType("webauthn.get".to_owned()).into(),
        AuthenticatorDataProblem::Malformed {
            reason: "short".to_owned(),
        }
        .into(),
        AuthenticatorDataProblem::UserPresenceMissing.into(),
        AuthenticatorDataProblem::BackupStateInconsistent.into(),
        AuthenticatorDataProblem::BackupEligibilityChanged.into(),
        AuthenticatorDataProblem::AttestedDataMissing.into(),
        AuthenticatorDataProblem::CredentialIdTooLong.into(),
        ChallengeProblem::Challenge.into(),
        ChallengeProblem::UserHandle.into(),
        ChallengeProblem::CeremonyType.into(),
        PasskeysError::ChallengeExpired,
        OriginProblem::NotAllowed.into(),
        OriginProblem::CrossOrigin.into(),
        PasskeysError::RpIdMismatch,
        PasskeysError::SignatureInvalid,
        PasskeysError::SignCountRegression { stored: 5, received: 3 },
        AlgorithmProblem::Id(-8).into(),
        AlgorithmProblem::Crypto {
            reason: "ES512".to_owned(),
        }
        .into(),
        PasskeysError::CredentialAlreadyRegistered,
        PasskeysError::CredentialNotFound,
        PasskeysError::MalformedCbor {
            reason: "trailing".to_owned(),
        },
        PasskeysError::InvalidCoseKey {
            reason: "curve".to_owned(),
        },
        PasskeysError::UserVerificationRequired,
        ConfigurationProblem::MissingRpId.into(),
        ConfigurationProblem::EmptyOrigins.into(),
        ConfigurationProblem::UnsupportedAlgorithm(-999).into(),
        ConfigurationProblem::ConveyanceMismatch {
            trust: "basic".to_owned(),
        }
        .into(),
        ConfigurationProblem::InvalidClockSkew {
            seconds: "-1".to_owned(),
            max: 3600,
        }
        .into(),
        ConfigurationProblem::UnreadableAnchor {
            format: format(),
            path: "/missing.pem".to_owned(),
        }
        .into(),
        ConfigurationProblem::InvalidValue {
            key: "origins".to_owned(),
            expected: "list_of_non_empty_strings".to_owned(),
            given: "\"\"".to_owned(),
        }
        .into(),
        AttestationProblem::MalformedStatement {
            format: format(),
            reason: "alg_not_cose".to_owned(),
        }
        .into(),
        AttestationProblem::MalformedStatement {
            format: format(),
            reason: "A host verifier's own words.".to_owned(),
        }
        .into(),
        AttestationProblem::SignatureMismatch { format: format() }.into(),
        AttestationProblem::AlgorithmMismatch {
            format: format(),
            claimed: -7,
            actual: -257,
        }
        .into(),
        AttestationProblem::AaguidMismatch.into(),
        AttestationProblem::CredentialKeyMismatch { format: format() }.into(),
        AttestationProblem::AppleNonceMismatch.into(),
        AttestationProblem::CertificateRequirement {
            format: format(),
            requirement: "subject_ou".to_owned(),
        }
        .into(),
        AttestationProblem::EcdaaUnsupported { format: format() }.into(),
        PasskeysError::AttestationRequired {
            trust: "basic".to_owned(),
            format: "none".to_owned(),
        },
        UntrustedProblem::RootNotAnchored {
            format: format(),
            subject: "CN=Root".to_owned(),
            fingerprint: "0123456789abcdef0123".to_owned(),
            issuer: "CN=Root".to_owned(),
        }
        .into(),
        UntrustedProblem::NoAnchors {
            format: format(),
            issuer: "CN=Root".to_owned(),
        }
        .into(),
        UntrustedProblem::SelfAttestationRejected { format: format() }.into(),
        UntrustedProblem::ChainNotLinked { format: format() }.into(),
        UntrustedProblem::IssuerNotCa {
            format: format(),
            subject: "CN=Leaf".to_owned(),
        }
        .into(),
        UntrustedProblem::PathLengthExceeded {
            format: format(),
            subject: "CN=CA".to_owned(),
            limit: 0,
        }
        .into(),
        UntrustedProblem::CertificateExpired {
            subject: "CN=Leaf".to_owned(),
            not_after: "2027-12-04T23:10:44Z".to_owned(),
            leeway: 60,
        }
        .into(),
        UntrustedProblem::CertificateNotYetValid {
            subject: "CN=Leaf".to_owned(),
            not_before: "2027-12-04T23:10:44Z".to_owned(),
            leeway: 60,
        }
        .into(),
        UntrustedProblem::AaguidNotAllowed { aaguid: None }.into(),
        PasskeysError::UnsupportedAttestationFormat {
            format: "tpm".to_owned(),
            supported: vec!["none".to_owned(), "packed".to_owned()],
        },
    ]
}

#[laravel::test(app = common::create)]
// The harness runs async bodies only.
#[allow(clippy::unused_async)]
async fn every_message_is_translated_in_both_languages(app: Application) -> laravel::Result<()> {
    let _ = &app;
    for error in every_error() {
        let english = error.to_string();
        assert!(!english.contains("passkeys::"), "{english}");
        assert!(
            !english.contains(':') || !english.contains(" :"),
            "an unreplaced placeholder: {english}"
        );
        let status = laravel::Error::from(error.clone()).status().as_u16();
        let expected = if error.kind() == "InvalidConfiguration" {
            500
        } else {
            422
        };
        assert_eq!(status, expected, "{}", error.kind());
        locale::set("sk");
        let slovak = error.to_string();
        locale::set("en");
        assert!(!slovak.contains("passkeys::"), "{slovak}");
        assert_ne!(slovak, english, "{} has no Slovak line", error.kind());
    }
    Ok(())
}

#[laravel::test(app = common::create)]
#[allow(clippy::unused_async)]
async fn the_messages_carry_the_php_details(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let message = |error: PasskeysError| error.to_string();
    assert_eq!(
        message(ClientDataProblem::WrongType("webauthn.create".to_owned()).into()),
        "The client data is invalid. (webauthn.create)"
    );
    assert_eq!(
        message(AlgorithmProblem::Id(-8).into()),
        "The credential algorithm is not supported. (-8)"
    );
    assert!(
        message(
            UntrustedProblem::RootNotAnchored {
                format: "packed".to_owned(),
                subject: "CN=Root".to_owned(),
                fingerprint: "0123456789abcdef0123".to_owned(),
                issuer: "CN=Root".to_owned(),
            }
            .into()
        )
        .contains("sha256 0123456789abcdef…")
    );
    assert!(
        message(
            AttestationProblem::MalformedStatement {
                format: "tpm".to_owned(),
                reason: "A host verifier's own words.".to_owned(),
            }
            .into()
        )
        .contains("A host verifier's own words.")
    );
    assert!(message(UntrustedProblem::AaguidNotAllowed { aaguid: None }.into()).contains("(none)"));
    Ok(())
}

#[test]
fn reasons_stay_out_of_the_message() {
    let error = PasskeysError::MalformedCbor {
        reason: "trailing bytes".to_owned(),
    };
    assert_eq!(error.reason(), Some("trailing bytes"));
    assert_eq!(PasskeysError::SignatureInvalid.reason(), None);
    assert_eq!(error.kind(), "MalformedCbor");

    let wrapped = laravel::Error::from(PasskeysError::CredentialNotFound);
    assert!(matches!(
        PasskeysError::lift(wrapped),
        PasskeysError::CredentialNotFound
    ));
    let foreign = PasskeysError::from(laravel::Error::msg("database down"));
    assert_eq!(foreign.kind(), "Framework");
    assert_eq!(foreign.to_string(), "database down");
}
