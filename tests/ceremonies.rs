//! Whole ceremonies through the API, with a virtual authenticator playing the browser.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, Timestamp};
use passkeys_for_rust_laravel::testing::{CborEncoder, VirtualAuthenticator};
use passkeys_for_rust_laravel::{
    AttestationConveyance, AuthenticationOptionsOverrides, AuthenticatorAttachment, ChallengeProblem, HasPasskeys,
    Passkey, PasskeyAuthenticated, PasskeyRegistered, PasskeySignCountRegressed, PasskeysError,
    RegistrationOptionsOverrides, ResidentKey, UserVerification, passkeys, passkeys_for,
};

use common::{User, user};

async fn enrol(user: &User, resident_key: bool) -> laravel::Result<(VirtualAuthenticator, Passkey)> {
    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let options = passkeys_for(user)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let response = authenticator.register(&options, resident_key)?;
    let passkey = passkeys_for(user).await?.register(&response, Some("Laptop")).await?;
    Ok((authenticator, passkey))
}

#[laravel::test(app = common::create)]
async fn registration_stores_the_credential_and_dispatches_the_event(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = laravel::event::fake();
    let ada = user("Ada", "ada@example.com").await?;
    let (authenticator, passkey) = enrol(&ada, true).await?;

    assert_eq!(passkey.credential_id, authenticator.credential_id());
    assert_eq!(passkey.authenticatable_type, "user");
    assert_eq!(passkey.authenticatable_id, ada.id);
    assert_eq!(passkey.attestation_format.as_deref(), Some("none"));
    assert_eq!(passkey.attestation_type.as_deref(), Some("none"));
    assert_eq!(passkey.transport_list(), vec!["internal".to_owned()]);
    assert_eq!(passkey.aaguid, None);
    assert_eq!(passkey.sign_count, 0);
    assert_eq!(passkey.user_handle, HasPasskeys::passkey_user_handle(&ada).await?);
    events.assert_dispatched_where::<PasskeyRegistered>(|event| event.passkey.id == passkey.id);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_options_carry_the_user_and_its_existing_passkeys(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada Lovelace", "ada@example.com").await?;
    let (authenticator, _) = enrol(&ada, true).await?;

    let overrides = RegistrationOptionsOverrides::new()
        .user_verification(UserVerification::Discouraged)
        .attestation(AttestationConveyance::Direct)
        .timeout_ms(1_000)
        .resident_key(ResidentKey::Preferred)
        .authenticator_attachment(AuthenticatorAttachment::Platform);
    let options = passkeys_for(&ada).await?.registration_options(overrides).await?;
    assert_eq!(options.rp_id, "example.com");
    assert_eq!(options.rp_name, "Example");
    assert_eq!(options.user_name, "ada@example.com");
    assert_eq!(options.user_display_name, "Ada Lovelace");
    assert_eq!(options.ceremony_id.len(), 40);
    assert!(options.ceremony_id.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert_eq!(options.challenge.len(), 43);
    assert_eq!(options.timeout_ms, 1_000);
    assert_eq!(options.attestation, AttestationConveyance::Direct);
    assert_eq!(options.user_verification, UserVerification::Discouraged);
    assert_eq!(options.resident_key, ResidentKey::Preferred);
    assert_eq!(
        options.authenticator_attachment,
        Some(AuthenticatorAttachment::Platform)
    );
    assert_eq!(options.exclude_credentials.len(), 1);
    assert_eq!(
        crypto_for_rust_laravel::codec::base64url::encode(&options.exclude_credentials[0].id),
        authenticator.credential_id()
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_discoverable_sign_in_finds_the_user_and_advances_the_counter(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, passkey) = enrol(&ada, true).await?;
    let events = laravel::event::fake();

    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    assert_eq!(options.allow_credentials.len(), 0);
    let response = authenticator.assert(&options, true, None)?;
    let signed_in = passkeys().await?.authenticate(&response, None).await?;

    assert_eq!(signed_in.id, passkey.id);
    assert_eq!(signed_in.sign_count, 1);
    assert!(signed_in.last_used_at.is_some());
    events.assert_dispatched::<PasskeyAuthenticated>();
    events.assert_not_dispatched::<PasskeySignCountRegressed>();
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_challenge_is_single_use(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, _) = enrol(&ada, true).await?;
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let response = authenticator.assert(&options, true, None)?;
    passkeys().await?.authenticate(&response, None).await?;

    let replay = passkeys().await?.authenticate(&response, None).await;
    assert!(matches!(replay, Err(PasskeysError::ChallengeExpired)), "{replay:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_challenge_expires(app: Application) -> laravel::Result<()> {
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, _) = enrol(&ada, true).await?;
    app.freeze_time();
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let response = authenticator.assert(&options, true, None)?;
    let later = laravel::now()
        .timestamp()
        .checked_add(SignedDuration::from_secs(61))
        .unwrap_or(Timestamp::MAX);
    app.travel_to(later);

    let expired = passkeys().await?.authenticate(&response, None).await;
    assert!(matches!(expired, Err(PasskeysError::ChallengeExpired)), "{expired:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_user_bound_sign_in_accepts_only_that_users_passkeys(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let grace = user("Grace", "grace@example.com").await?;
    let (mut ada_key, ada_passkey) = enrol(&ada, false).await?;
    let (mut grace_key, _) = enrol(&grace, false).await?;

    let options = passkeys_for(&ada)
        .await?
        .authentication_options(AuthenticationOptionsOverrides::default())
        .await?;
    assert_eq!(options.allow_credentials.len(), 1);
    let foreign = grace_key.assert(&options, true, None)?;
    let refused = passkeys().await?.authenticate(&foreign, None).await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)), "{refused:?}");

    let options = passkeys_for(&ada)
        .await?
        .authentication_options(AuthenticationOptionsOverrides::default())
        .await?;
    let own = ada_key.assert(&options, true, None)?;
    assert_eq!(passkeys_for(&ada).await?.authenticate(&own).await?.id, ada_passkey.id);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_user_scoped_sign_in_refuses_another_users_passkey(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let grace = user("Grace", "grace@example.com").await?;
    let (mut grace_key, _) = enrol(&grace, true).await?;
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let response = grace_key.assert(&options, true, None)?;

    let refused = passkeys_for(&ada).await?.authenticate(&response).await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)), "{refused:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_counter_that_does_not_advance_is_flagged(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, _) = enrol(&ada, true).await?;
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, Some(5))?, None)
        .await?;

    let events = laravel::event::fake();
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let passkey = passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, Some(3))?, None)
        .await?;
    assert_eq!(passkey.sign_count, 5);
    events.assert_dispatched_where::<PasskeySignCountRegressed>(|event| event.stored == 5 && event.received == 3);
    Ok(())
}

fn create_rejecting() -> Application {
    common::configure_with(&[("PASSKEYS_SIGN_COUNT_POLICY", "reject")]).create()
}

#[laravel::test(app = create_rejecting)]
async fn a_counter_that_does_not_advance_is_refused_under_reject(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, _) = enrol(&ada, true).await?;
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, Some(5))?, None)
        .await?;
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let refused = passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, Some(5))?, None)
        .await;
    let Err(error) = refused else {
        panic!("a repeated counter signed in");
    };
    assert_eq!(error.to_string(), "The signature counter did not advance. (5 <= 5)");
    assert_eq!(laravel::Error::from(error).status().as_u16(), 422);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn user_verification_is_enforced_unless_relaxed(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, _) = enrol(&ada, true).await?;

    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let refused = passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, false, None)?, None)
        .await;
    assert!(
        matches!(refused, Err(PasskeysError::UserVerificationRequired)),
        "{refused:?}"
    );

    let relaxed = AuthenticationOptionsOverrides::new()
        .user_verification(UserVerification::Preferred)
        .timeout_ms(5_000);
    let options = passkeys().await?.authentication_options(None, relaxed).await?;
    assert_eq!(options.timeout_ms, 5_000);
    passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, false, None)?, None)
        .await?;
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_credential_registers_once(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, _) = enrol(&ada, true).await?;
    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let again = authenticator.register(&options, true)?;
    let refused = passkeys_for(&ada).await?.register(&again, None).await;
    assert!(
        matches!(refused, Err(PasskeysError::CredentialAlreadyRegistered)),
        "{refused:?}"
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_registration_challenge_belongs_to_its_user(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let grace = user("Grace", "grace@example.com").await?;
    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let response = authenticator.register(&options, true)?;

    let refused = passkeys_for(&grace).await?.register(&response, None).await;
    assert!(
        matches!(
            refused,
            Err(PasskeysError::ChallengeMismatch(ChallengeProblem::UserHandle))
        ),
        "{refused:?}"
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_sign_in_challenge_cannot_register(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let creation = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let request = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let mut response = authenticator.register(&creation, true)?;
    response.ceremony_id = Some(request.ceremony_id.clone());
    let refused = passkeys_for(&ada).await?.register(&response, None).await;
    assert!(
        matches!(
            refused,
            Err(PasskeysError::ChallengeMismatch(ChallengeProblem::CeremonyType))
        ),
        "{refused:?}"
    );

    response.ceremony_id = None;
    let missing = passkeys_for(&ada).await?.register(&response, None).await;
    assert!(matches!(missing, Err(PasskeysError::ChallengeExpired)), "{missing:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_wrong_relying_party_or_origin_is_refused(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let mut elsewhere = VirtualAuthenticator::es256(Some("evil.example"), None)?;
    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let refused = passkeys_for(&ada)
        .await?
        .register(&elsewhere.register(&options, true)?, None)
        .await;
    assert!(matches!(refused, Err(PasskeysError::RpIdMismatch)), "{refused:?}");

    let mut phishing = VirtualAuthenticator::es256(None, Some("https://evil.example"))?;
    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let refused = passkeys_for(&ada)
        .await?
        .register(&phishing.register(&options, true)?, None)
        .await;
    assert!(matches!(refused, Err(PasskeysError::OriginMismatch(_))), "{refused:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_responses_round_trip_through_json(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let response = authenticator.register(&options, true)?;
    let decoded = passkeys_for_rust_laravel::RegistrationResponse::try_from(&response.to_value())?;
    assert_eq!(decoded, response);

    let request = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let assertion = authenticator.assert(&request, true, None)?;
    let decoded = passkeys_for_rust_laravel::AuthenticationResponse::try_from(&assertion.to_value())?;
    assert_eq!(decoded, assertion);

    let malformed = passkeys_for_rust_laravel::RegistrationResponse::from_value(&serde_json::json!({"id": "AA"}));
    assert!(matches!(malformed, Err(PasskeysError::InvalidClientData(_))));
    Ok(())
}

#[test]
fn the_cbor_encoder_writes_shortest_heads() {
    assert_eq!(CborEncoder::uint(23), vec![0x17]);
    assert_eq!(CborEncoder::uint(24), vec![0x18, 24]);
    assert_eq!(CborEncoder::uint(256), vec![0x19, 1, 0]);
    assert_eq!(CborEncoder::uint(65_536), vec![0x1A, 0, 1, 0, 0]);
    assert_eq!(CborEncoder::uint(1 << 32), vec![0x1B, 0, 0, 0, 1, 0, 0, 0, 0]);
    assert_eq!(CborEncoder::nint(-1), vec![0x20]);
    assert_eq!(CborEncoder::tstr("a"), vec![0x61, b'a']);
    assert_eq!(CborEncoder::arr(&[CborEncoder::uint(1)]), vec![0x81, 1]);
    assert_eq!(CborEncoder::simple(true), vec![0xF5]);
    assert_eq!(CborEncoder::simple(false), vec![0xF4]);
}
