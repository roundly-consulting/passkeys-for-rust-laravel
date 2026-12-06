//! The fake: canned options, real rows, recorded calls and the PHP twin's assertion messages.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Arc;

use laravel::testing::prelude::*;
use passkeys_for_rust_laravel::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, AuthenticationResponse, Passkey, PasskeyAuthenticated,
    PasskeyRegistered, PasskeysApi, PasskeysError, PasskeysFake, RegistrationOptionsOverrides, RegistrationResponse,
    passkeys, passkeys_for,
};

use common::user;

fn registration() -> RegistrationResponse {
    RegistrationResponse {
        raw_id: vec![1],
        client_data_json: b"{}".to_vec(),
        attestation_object: Vec::new(),
        transports: Vec::new(),
        ceremony_id: None,
    }
}

fn assertion() -> AuthenticationResponse {
    AuthenticationResponse {
        raw_id: vec![1],
        client_data_json: b"{}".to_vec(),
        authenticator_data: Vec::new(),
        signature: Vec::new(),
        user_handle: None,
        ceremony_id: None,
    }
}

fn swap(app: &Application) -> Arc<PasskeysFake> {
    let fake = Arc::new(PasskeysFake::new());
    app.swap_as(fake.clone() as Arc<dyn PasskeysApi>);
    fake
}

#[laravel::test(app = common::create)]
async fn the_fake_registers_and_signs_in_without_an_authenticator(app: Application) -> laravel::Result<()> {
    let fake = swap(&app);
    let events = laravel::event::fake();
    let ada = user("Ada", "ada@example.com").await?;
    fake.assert_nothing_registered();

    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    assert_eq!(options.ceremony_id, "fake-ceremony");
    assert_eq!(options.rp_id, "localhost");
    assert_eq!(options.rp_name, "Fake");
    assert_eq!(options.challenge, "ZmFrZS1jaGFsbGVuZ2UtMDAwMDAwMDAwMDAwMDAwMDA");

    let passkey = passkeys_for(&ada)
        .await?
        .register(&registration(), Some("Laptop"))
        .await?;
    assert_eq!(passkey.name.as_deref(), Some("Laptop"));
    assert_eq!(passkey.authenticatable_id, ada.id);
    fake.assert_registered();
    fake.assert_registered_for(&ada);
    fake.assert_registration_count(1);
    events.assert_dispatched::<PasskeyRegistered>();

    let options = passkeys_for(&ada)
        .await?
        .authentication_options(AuthenticationOptionsOverrides::default())
        .await?;
    assert_eq!(options.allow_credentials.len(), 1);
    let signed_in = passkeys_for(&ada).await?.authenticate(&assertion()).await?;
    assert_eq!(signed_in.id, passkey.id);
    fake.assert_authenticated();
    fake.assert_authenticated_for(&ada);
    fake.assert_authentication_count(1);
    events.assert_dispatched::<PasskeyAuthenticated>();
    assert_eq!(fake.registrations().len(), 1);
    assert_eq!(fake.authentications().len(), 1);

    let renamed = passkeys_for(&ada).await?.rename(passkey.id, "Phone").await?;
    assert_eq!(renamed.name.as_deref(), Some("Phone"));
    fake.assert_renamed(Some(passkey.id), Some("Phone"));
    fake.assert_renamed(None, None);
    passkeys_for(&ada).await?.revoke(passkey.id).await?;
    fake.assert_revoked(Some(passkey.id));
    assert_eq!(passkeys_for(&ada).await?.count().await?, 0);
    assert!(!passkeys_for(&ada).await?.exists().await?);
    assert_eq!(passkeys_for(&ada).await?.list().await?.len(), 0);
    assert!(passkeys_for(&ada).await?.find(passkey.id).await?.is_none());
    assert_eq!(passkeys().await?.attestation_formats().await?.len(), 3);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_fake_fails_on_cue(app: Application) -> laravel::Result<()> {
    let fake = swap(&app);
    let ada = user("Ada", "ada@example.com").await?;
    fake.fail_registration_with(PasskeysError::SignatureInvalid);
    let refused = passkeys_for(&ada).await?.register(&registration(), None).await;
    assert!(matches!(refused, Err(PasskeysError::SignatureInvalid)));
    fake.accept_registration();

    fake.reject_authentication();
    let refused = passkeys().await?.authenticate(&assertion(), None).await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)));
    fake.assert_authentication_failed();
    fake.accept_authentication();

    // Without a registration, the fake invents a passkey, which no expectation of a user matches.
    let expect = AuthenticationExpectation::owner(&ada);
    let refused = passkeys().await?.authenticate(&assertion(), Some(&expect)).await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)));
    let invented = passkeys().await?.authenticate(&assertion(), None).await?;
    assert_eq!(invented.authenticatable_type, "user");

    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    assert_eq!(options.allow_credentials.len(), 0);

    let chosen = passkeys_for(&ada).await?.register(&registration(), None).await?;
    let mut revoked = chosen.clone();
    revoked.trash().await?;
    fake.authenticates_as(revoked);
    let refused = passkeys().await?.authenticate(&assertion(), None).await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)));

    let other = Passkey::factory().create().await?;
    fake.authenticates_as(other);
    let refused = passkeys().await?.authenticate(&assertion(), None).await;
    assert!(
        matches!(refused, Err(PasskeysError::CredentialNotFound)),
        "an unowned row signed in"
    );
    fake.assert_nothing_renamed();
    fake.assert_nothing_revoked();
    Ok(())
}

#[test]
#[should_panic(expected = "Expected at least one registration, but none was recorded.")]
fn a_missing_registration_fails_with_the_php_message() {
    PasskeysFake::new().assert_registered();
}

#[test]
#[should_panic(expected = "Expected at least one successful authentication, but none succeeded.")]
fn a_missing_authentication_fails_with_the_php_message() {
    PasskeysFake::default().assert_authenticated();
}

#[test]
#[should_panic(expected = "Expected at least one failed authentication, but none failed.")]
fn a_missing_failure_fails_with_the_php_message() {
    PasskeysFake::new().assert_authentication_failed();
}

#[test]
#[should_panic(expected = "Expected 2 registration(s), but 0 were recorded.")]
fn a_wrong_registration_count_fails_with_the_php_message() {
    PasskeysFake::new().assert_registration_count(2);
}

#[test]
#[should_panic(expected = "Expected 1 authentication(s), but 0 were recorded.")]
fn a_wrong_authentication_count_fails_with_the_php_message() {
    PasskeysFake::new().assert_authentication_count(1);
}

#[test]
#[should_panic(expected = "Expected a matching passkey rename, but none was recorded.")]
fn a_missing_rename_fails_with_the_php_message() {
    PasskeysFake::new().assert_renamed(None, None);
}

#[test]
#[should_panic(expected = "Expected a matching passkey revocation, but none was recorded.")]
fn a_missing_revocation_fails_with_the_php_message() {
    PasskeysFake::new().assert_revoked(None);
}
