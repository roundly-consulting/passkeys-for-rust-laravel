//! The settings: env names, defaults, fallbacks and the checks that stop a bad boot.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use passkeys_for_rust_laravel::{
    AttestationConveyance, AttestationTrust, AuthenticationOptionsOverrides, ConfigurationProblem, PasskeySettings,
    PasskeysConfig, PasskeysError, RegistrationOptionsOverrides, ResidentKey, SignCountPolicy, UserVerification,
    passkeys, passkeys_for,
};

fn base() -> PasskeysConfig {
    PasskeysConfig {
        run_migrations: true,
        rp_id: None,
        rp_name: None,
        origins: "https://example.com".to_owned(),
        allow_cross_origin: false,
        algorithms: "-7,-257".to_owned(),
        timeout_ms: 60_000,
        attestation: "none".to_owned(),
        user_verification: "required".to_owned(),
        resident_key: "required".to_owned(),
        challenge_store: None,
        challenge_ttl: 60,
        challenge_bytes: 32,
        sign_count_policy: "flag".to_owned(),
        attestation_trust: "ignore".to_owned(),
        reject_unknown_fmt: false,
        attestation_default_anchors: true,
        attestation_anchor_paths: String::new(),
        attestation_clock_skew: 60,
        aaguids_allowed: String::new(),
        user_handle_column: "passkey_user_handle".to_owned(),
        user_handle_bytes: 32,
        user_name_attribute: "email".to_owned(),
        user_display_name_attribute: "name".to_owned(),
        key_type: "bigint".to_owned(),
    }
}

fn settings(config: &PasskeysConfig) -> Result<PasskeySettings, PasskeysError> {
    config.settings_for(Some("https://login.example.org:8443/app"), Some("Acme"))
}

#[test]
fn the_defaults_match_the_php_twin() -> Result<(), PasskeysError> {
    let settings = settings(&base())?;
    assert_eq!(settings.rp_id.as_deref(), Some("login.example.org"));
    assert_eq!(settings.rp_name, "Acme");
    assert_eq!(settings.origins, vec!["https://example.com".to_owned()]);
    assert_eq!(settings.algorithms, vec![-7, -257]);
    assert_eq!(settings.attestation, AttestationConveyance::None);
    assert_eq!(settings.user_verification, UserVerification::Required);
    assert_eq!(settings.resident_key, ResidentKey::Required);
    assert_eq!(settings.sign_count_policy, SignCountPolicy::Flag);
    assert_eq!(settings.attestation_trust, AttestationTrust::Ignore);
    assert_eq!(settings.challenge_ttl_for(60_000), 60);
    assert_eq!(settings.anchor_paths_for("packed"), [] as [String; 0]);
    Ok(())
}

#[test]
fn values_are_read_as_the_php_twin_reads_them() -> Result<(), PasskeysError> {
    let mut config = base();
    config.rp_id = Some("example.com".to_owned());
    config.rp_name = Some("  ".to_owned());
    config.origins = " https://a.example , ,https://b.example ".to_owned();
    config.algorithms = "-8, -7".to_owned();
    config.attestation = "direct".to_owned();
    config.attestation_trust = "basic".to_owned();
    config.aaguids_allowed = "ADCE0002-35BC-C60A-648B-0B25F1F05503".to_owned();
    config.attestation_anchor_paths = "packed=/a.pem, packed=/b.pem,apple=/c.pem".to_owned();
    config.challenge_store = Some("array".to_owned());
    config.user_name_attribute = String::new();
    let settings = settings(&config)?;
    assert_eq!(settings.rp_id.as_deref(), Some("example.com"));
    assert_eq!(settings.rp_name, "Acme");
    assert_eq!(
        settings.origins,
        vec!["https://a.example".to_owned(), "https://b.example".to_owned()]
    );
    assert_eq!(settings.algorithms, vec![-8, -7]);
    assert_eq!(
        settings.allowed_aaguids,
        vec!["adce0002-35bc-c60a-648b-0b25f1f05503".to_owned()]
    );
    assert_eq!(
        settings.anchor_paths_for("packed"),
        ["/a.pem".to_owned(), "/b.pem".to_owned()]
    );
    assert_eq!(settings.challenge_store.as_deref(), Some("array"));
    assert_eq!(settings.user_name_attribute, "email");

    let empty = PasskeysConfig {
        algorithms: String::new(),
        ..base()
    };
    assert_eq!(empty.settings_for(None, None)?.algorithms, vec![-7, -257]);
    assert_eq!(empty.settings_for(None, None)?.rp_name, "Laravel");
    assert_eq!(empty.settings_for(None, None)?.rp_id, None);
    Ok(())
}

fn refused(config: &PasskeysConfig) -> String {
    match settings(config) {
        Ok(_) => panic!("settings accepted"),
        Err(error) => {
            assert_eq!(laravel::Error::from(error.clone()).status().as_u16(), 500);
            error.to_string()
        }
    }
}

#[laravel::test(app = common::create)]
// The harness runs async bodies only.
#[allow(clippy::unused_async)]
async fn bad_settings_are_refused_with_the_php_message(app: Application) -> laravel::Result<()> {
    let _ = &app;
    assert!(
        refused(&PasskeysConfig {
            algorithms: "-7,-999".to_owned(),
            ..base()
        })
        .contains("-999")
    );
    assert!(
        refused(&PasskeysConfig {
            algorithms: "ES256".to_owned(),
            ..base()
        })
        .contains("PASSKEYS_ALGORITHMS")
    );
    assert!(
        refused(&PasskeysConfig {
            attestation_trust: "basic".to_owned(),
            ..base()
        })
        .contains("basic")
    );
    assert!(
        refused(&PasskeysConfig {
            attestation_clock_skew: 3601,
            ..base()
        })
        .contains("3600")
    );
    // The default build stores integer owner keys: uuid and ulid need their features.
    for key_type in ["uuid", " ULID "] {
        let message = refused(&PasskeysConfig {
            key_type: key_type.to_owned(),
            ..base()
        });
        assert!(message.contains("PASSKEYS_KEY_TYPE"), "{message}");
        assert!(message.contains("expected bigint"), "{message}");
        assert!(message.contains("`uuid-keys` or `ulid-keys` feature"), "{message}");
    }
    assert!(
        refused(&PasskeysConfig {
            key_type: "string".to_owned(),
            ..base()
        })
        .contains("expected one of bigint, uuid, ulid")
    );
    for key_type in ["", " BigInt "] {
        let accepted = settings(&PasskeysConfig {
            key_type: key_type.to_owned(),
            ..base()
        });
        assert!(accepted.is_ok(), "{key_type:?}: {accepted:?}");
    }
    assert!(
        refused(&PasskeysConfig {
            user_verification: "sometimes".to_owned(),
            ..base()
        })
        .contains("PASSKEYS_USER_VERIFICATION")
    );
    assert!(
        refused(&PasskeysConfig {
            timeout_ms: 0,
            ..base()
        })
        .contains("PASSKEYS_TIMEOUT_MS")
    );
    assert!(
        refused(&PasskeysConfig {
            user_handle_bytes: 8,
            ..base()
        })
        .contains("PASSKEYS_USER_HANDLE_BYTES")
    );
    assert!(
        refused(&PasskeysConfig {
            attestation_anchor_paths: "packed".to_owned(),
            ..base()
        })
        .contains("PASSKEYS_ATTESTATION_ANCHOR_PATHS")
    );
    assert!(
        refused(&PasskeysConfig {
            attestation_anchor_paths: "packed=".to_owned(),
            ..base()
        })
        .contains("attestation_anchors.paths.packed")
    );
    Ok(())
}

#[test]
fn a_missing_relying_party_refuses_ceremonies() {
    let settings = PasskeysConfig {
        origins: String::new(),
        ..base()
    }
    .settings_for(None, None);
    let Ok(settings) = settings else {
        panic!("settings refused");
    };
    assert!(matches!(
        settings.require_rp_id(),
        Err(PasskeysError::InvalidConfiguration(ConfigurationProblem::MissingRpId))
    ));
    assert!(matches!(
        settings.require_origins(),
        Err(PasskeysError::InvalidConfiguration(ConfigurationProblem::EmptyOrigins))
    ));
}

#[laravel::test]
async fn the_test_application_boots() {
    common::create().boot().await.unwrap_or_else(|error| panic!("{error}"));
}

#[laravel::test]
async fn a_bad_setting_stops_the_boot() {
    let error = common::configure_with(&[("PASSKEYS_SIGN_COUNT_POLICY", "ignore")])
        .create()
        .boot()
        .await
        .err()
        .map_or_default(|error| error.to_string());
    assert!(error.contains("PASSKEYS_SIGN_COUNT_POLICY"), "{error}");
}

fn create_without_origins() -> Application {
    common::configure_with(&[("PASSKEYS_ORIGINS", "")]).create()
}

#[laravel::test(app = create_without_origins)]
async fn ceremonies_need_origins(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = common::user("Ada", "ada@example.com").await?;
    let refused = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await;
    let Err(error) = refused else {
        panic!("options without origins");
    };
    assert_eq!(error.kind(), "InvalidConfiguration");
    assert!(
        passkeys()
            .await?
            .authentication_options(None, AuthenticationOptionsOverrides::default())
            .await
            .is_err()
    );
    Ok(())
}

fn create_from_env() -> Application {
    common::configure_with(&[
        ("PASSKEYS_ALGORITHMS", "-8"),
        ("PASSKEYS_CHALLENGE_STORE", "array"),
        ("PASSKEYS_TIMEOUT_MS", "120000"),
    ])
    .create()
}

#[laravel::test(app = create_from_env)]
// The harness runs async bodies only.
#[allow(clippy::unused_async)]
async fn the_env_names_reach_the_settings(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let settings = PasskeySettings::current()?;
    assert_eq!(settings.algorithms, vec![-8]);
    assert_eq!(settings.challenge_store.as_deref(), Some("array"));
    assert_eq!(settings.challenge_ttl_for(settings.timeout_ms), 120);
    assert_eq!(PasskeysConfig::current().timeout_ms, 120_000);
    Ok(())
}

/// An application without the passkeys provider.
fn without_provider() -> Application {
    Application::configure().create()
}

#[laravel::test(app = without_provider)]
async fn an_app_without_the_provider_gets_an_error_not_a_panic(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let settings = PasskeySettings::current();
    assert!(
        matches!(
            settings,
            Err(PasskeysError::InvalidConfiguration(ConfigurationProblem::Setting(_)))
        ),
        "{settings:?}"
    );
    assert!(
        passkeys_for_rust_laravel::actions::VerifyAuthentication::from_container()
            .await
            .is_err()
    );
    assert_eq!(PasskeysConfig::current().user_handle_column, "passkey_user_handle");
    Ok(())
}
