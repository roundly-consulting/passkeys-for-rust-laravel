//! Owners keyed by UUID or ULID (`PASSKEYS_KEY_TYPE=uuid|ulid`), built with the `uuid-keys` /
//! `ulid-keys` feature: `cargo test --features sqlite,testing,uuid-keys --test string_keys`. The
//! PHP twin's string-keyed `passkeys.key_type` (`morphKey('authenticatable', …)`).

#![allow(missing_docs)]
#![cfg(all(feature = "testing", any(feature = "uuid-keys", feature = "ulid-keys")))]

use std::sync::Arc;

use laravel::foundation::ApplicationBuilder;
use laravel::model::{create, model, update};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use passkeys_for_rust_laravel::testing::VirtualAuthenticator;
use passkeys_for_rust_laravel::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, HasPasskeys, HostKey, ModelRef, Passkey, PasskeyUser,
    PasskeysApi, PasskeysError, PasskeysFake, PasskeysServiceProvider, RegistrationOptionsOverrides, SoftDeletable,
    host_key_type, passkeys, passkeys_for,
};

laravel::db::migrations!(fn string_migrations = "tests/string_migrations");

/// An owner keyed by UUID or ULID, with soft deletes.
#[model(table = "members", morph = "member")]
pub struct Member {
    pub id: HostKey,
    pub name: Option<String>,
    pub email: Option<String>,
    pub passkey_user_handle: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
    pub deleted_at: Option<Timestamp>,
}

impl HasPasskeys for Member {}

impl SoftDeletable for Member {
    const DELETED_AT: Option<&'static str> = Some("deleted_at");
}

fn new_key() -> HostKey {
    #[cfg(feature = "uuid-keys")]
    {
        laravel::str::uuid7()
    }
    #[cfg(feature = "ulid-keys")]
    {
        laravel::str::ulid()
    }
}

fn configure(key_type: &str) -> ApplicationBuilder {
    let connection = std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned());
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned());
    testing_for_rust_laravel::app::configure(
        env!("CARGO_MANIFEST_DIR"),
        PasskeysServiceProvider::new().owner::<Member>(),
    )
    .with_envs(
        [
            ("DB_CONNECTION", connection.as_str()),
            ("DATABASE_URL", url.as_str()),
            ("PASSKEYS_RP_ID", "example.com"),
            ("PASSKEYS_RP_NAME", "Example"),
            ("PASSKEYS_ORIGINS", "https://example.com"),
            ("PASSKEYS_KEY_TYPE", key_type),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned())),
    )
    .with_migrations(string_migrations())
    .refresh_database()
}

fn keyed() -> Application {
    configure(host_key_type()).create()
}

async fn member(name: &str) -> laravel::Result<Member> {
    create!(Member {
        id: new_key(),
        name: Some(name.to_owned()),
        email: Some(format!("{name}@example.com")),
    })
    .await
}

async fn enrol(member: &Member) -> laravel::Result<(VirtualAuthenticator, Passkey)> {
    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let options = passkeys_for(member)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let response = authenticator.register(&options, true)?;
    let passkey = passkeys_for(member).await?.register(&response, Some("Laptop")).await?;
    Ok((authenticator, passkey))
}

#[laravel::test(app = keyed)]
async fn string_keyed_owners_register_sign_in_and_manage_passkeys(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = member("ada").await?;
    let grace = member("grace").await?;
    let (mut authenticator, passkey) = enrol(&ada).await?;
    assert_eq!(passkey.authenticatable_type, "member");
    assert_eq!(passkey.authenticatable_id, ada.id);
    assert_eq!(passkey.owner(), ModelRef::of(&ada));
    assert_eq!(ada.passkey_owner_key(), ada.id);

    // A discoverable sign-in resolves the string-keyed owner and checks its stored handle.
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let response = authenticator.assert(&options, true, None)?;
    let signed_in = passkeys()
        .await?
        .authenticate(&response, Some(&AuthenticationExpectation::owner(&ada)))
        .await?;
    assert_eq!(signed_in.id, passkey.id);

    // Another owner's expectation refuses it.
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let response = authenticator.assert(&options, true, None)?;
    let refused = passkeys()
        .await?
        .authenticate(&response, Some(&AuthenticationExpectation::owner(&grace)))
        .await;
    assert!(refused.is_err(), "{refused:?}");

    assert_eq!(ada.passkey_count().await?, 1);
    assert!(!grace.has_passkeys().await?);
    let renamed = passkeys_for(&ada).await?.rename(passkey.id, "Phone").await?;
    assert_eq!(renamed.name.as_deref(), Some("Phone"));
    assert!(passkeys_for(&grace).await?.find(passkey.id).await?.is_none());
    passkeys_for(&ada).await?.revoke(passkey.id).await?;
    assert!(!ada.has_passkeys().await?);
    Ok(())
}

#[laravel::test(app = keyed)]
async fn a_trashed_string_keyed_owner_cannot_sign_in(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let mut ada = member("ada").await?;
    let (mut authenticator, _) = enrol(&ada).await?;
    let now = laravel::now().timestamp();
    update!(ada { deleted_at: Some(now) }).await?;

    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let response = authenticator.assert(&options, true, None)?;
    let refused = passkeys().await?.authenticate(&response, None).await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)), "{refused:?}");
    Ok(())
}

#[laravel::test(app = keyed)]
async fn the_factory_and_the_fake_take_string_keys(app: Application) -> laravel::Result<()> {
    let ada = member("ada").await?;
    let made = Passkey::factory()
        .for_owner(&ModelRef::of(&ada), "aGFuZGxl")
        .create()
        .await?;
    assert_eq!(made.authenticatable_id, ada.id);
    let random = Passkey::factory().create().await?;
    assert!(matches!(
        random.owner().id,
        passkeys_for_rust_laravel::RefKey::String(_)
    ));

    // ULIDs read in upper case too; mixed case and integers are not keys of this build.
    let canonical = ada.id.to_string();
    if host_key_type() == "ulid" {
        let lower = Passkey::factory()
            .for_owner(&ModelRef::new("member", canonical.to_uppercase()), "aGFuZGxl")
            .create()
            .await?;
        assert_eq!(lower.authenticatable_id, ada.id);
    }
    let integer = std::panic::catch_unwind(|| Passkey::factory().for_owner(&ModelRef::new("member", 5_i64), "x"));
    assert!(integer.is_err(), "an integer key is not this build's");

    let fake = Arc::new(PasskeysFake::new());
    app.swap_as(fake.clone() as Arc<dyn PasskeysApi>);
    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let response = authenticator.register(&options, true)?;
    let registered = passkeys_for(&ada).await?.register(&response, None).await?;
    assert_eq!(registered.authenticatable_id, ada.id);
    fake.assert_registered_for(&ada);
    assert_eq!(fake.registrations()[0].owner_key, ada.id);
    Ok(())
}

#[laravel::test]
async fn a_key_type_other_than_the_build_stores_stops_the_boot() {
    for key_type in ["bigint", "", if host_key_type() == "uuid" { "ulid" } else { "uuid" }] {
        let error = configure(key_type)
            .create()
            .boot()
            .await
            .err()
            .map_or_default(|error| error.to_string());
        assert!(error.contains("PASSKEYS_KEY_TYPE"), "{key_type}: {error}");
        assert!(error.contains(&format!("expected {}", host_key_type())), "{error}");
    }
    let upper = configure(&format!(" {} ", host_key_type().to_uppercase()))
        .create()
        .boot()
        .await;
    assert!(upper.is_ok(), "the build's key type in any case boots");
}

/// Q28: a ULID owner key is bound and stored lower case, as PHP's `HasUlids` writes it, so a
/// passkey row PHP wrote matches however the caller spells the key.
#[cfg(feature = "ulid-keys")]
#[laravel::test(app = keyed)]
async fn ulid_owner_keys_are_stored_and_matched_lower_case(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = member("ada").await?;
    let (_, passkey) = enrol(&ada).await?;
    let stored: Vec<String> = laravel::db::table("passkeys")
        .select(["authenticatable_id"])
        .pluck("authenticatable_id")
        .await?;
    assert_eq!(stored, vec![ada.id.to_string().to_lowercase()]);
    let upper = Passkey::factory()
        .for_owner(&ModelRef::new("member", ada.id.to_string().to_uppercase()), "aGFuZGxl")
        .create()
        .await?;
    assert_eq!(upper.authenticatable_id, ada.id);
    assert_eq!(ada.passkey_count().await?, 2);
    assert!(passkeys_for(&ada).await?.find(passkey.id).await?.is_some());
    Ok(())
}
