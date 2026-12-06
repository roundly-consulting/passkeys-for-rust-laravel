//! Listing, renaming and revoking passkeys, the host trait's verbs and the owner registry.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::model::{create, update};
use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use passkeys_for_rust_laravel::testing::VirtualAuthenticator;
use passkeys_for_rust_laravel::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, HasPasskeys, Passkey, PasskeyRenamed, PasskeyResource,
    PasskeyRevoked, PasskeysError, RegistrationOptionsOverrides, passkeys, passkeys_for,
};

use common::{Member, User, user};

async fn enrol(owner: &dyn passkeys_for_rust_laravel::PasskeyUser) -> laravel::Result<(VirtualAuthenticator, Passkey)> {
    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let options = passkeys_for(owner)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let passkey = passkeys_for(owner)
        .await?
        .register(&authenticator.register(&options, true)?, None)
        .await?;
    Ok((authenticator, passkey))
}

#[laravel::test(app = common::create)]
async fn passkeys_list_newest_first_and_stay_with_their_owner(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let ada = user("Ada", "ada@example.com").await?;
    let grace = user("Grace", "grace@example.com").await?;
    let (_, first) = enrol(&ada).await?;
    let later = laravel::now()
        .timestamp()
        .checked_add(SignedDuration::from_secs(60))
        .unwrap_or(Timestamp::MAX);
    app.travel_to(later);
    let (_, second) = enrol(&ada).await?;
    let (_, foreign) = enrol(&grace).await?;

    let listed: Vec<i64> = ada.passkeys().await?.iter().map(|passkey| passkey.id).collect();
    assert_eq!(listed, vec![second.id, first.id]);
    assert_eq!(ada.passkey_count().await?, 2);
    assert!(ada.has_passkeys().await?);
    assert_eq!(
        passkeys_for(&ada)
            .await?
            .find(first.id)
            .await?
            .map(|passkey| passkey.id),
        Some(first.id)
    );
    assert!(passkeys_for(&ada).await?.find(foreign.id).await?.is_none());
    assert!(passkeys_for(&ada).await?.exists().await?);
    assert_eq!(passkeys_for(&ada).await?.count().await?, 2);
    assert_eq!(passkeys_for(&ada).await?.list().await?.len(), 2);
    assert!(format!("{:?}", passkeys_for(&ada).await?).contains("user"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn renaming_records_the_previous_name(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = laravel::event::fake();
    let ada = user("Ada", "ada@example.com").await?;
    let (_, passkey) = enrol(&ada).await?;
    let renamed = passkeys_for(&ada).await?.rename(passkey.id, "Phone").await?;
    assert_eq!(renamed.name.as_deref(), Some("Phone"));
    events.assert_dispatched_where::<PasskeyRenamed>(|event| {
        event.previous_name.is_none() && event.passkey.name.as_deref() == Some("Phone")
    });

    let grace = user("Grace", "grace@example.com").await?;
    let refused = passkeys_for(&grace).await?.rename(passkey.id, "Mine").await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)), "{refused:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_revoked_passkey_is_gone_and_cannot_sign_in(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, passkey) = enrol(&ada).await?;
    let events = laravel::event::fake();
    passkeys_for(&ada).await?.revoke(passkey.id).await?;
    events.assert_dispatched_where::<PasskeyRevoked>(|event| event.passkey.id == passkey.id);
    assert!(!ada.has_passkeys().await?);

    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let refused = passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, None)?, None)
        .await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)), "{refused:?}");

    let again = passkeys_for(&ada).await?.revoke(passkey.id).await;
    assert!(matches!(again, Err(PasskeysError::CredentialNotFound)), "{again:?}");

    let mut row = Passkey::query()
        .filter(Passkey::id.eq(passkey.id))
        .first()
        .await?
        .ok_or_else(|| laravel::Error::msg("missing"))?;
    assert!(row.trashed());
    row.restore().await?;
    assert!(!row.trashed());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_owner_must_still_hold_the_passkey(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, _) = enrol(&ada).await?;
    let mut changed: User = ada.clone();
    update!(changed {
        passkey_user_handle: Some("cm90YXRlZA".to_owned())
    })
    .await?;

    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let refused = passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, None)?, None)
        .await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)), "{refused:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_soft_deleted_owner_cannot_sign_in(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let member = create!(Member {
        name: Some("Mia".to_owned()),
        email: Some("mia@example.com".to_owned()),
    })
    .await?;
    let (mut authenticator, _) = enrol(&member).await?;
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, None)?, None)
        .await?;

    let mut gone = member.clone();
    update!(gone {
        deleted_at: Some(laravel::now().timestamp())
    })
    .await?;
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let refused = passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, None)?, None)
        .await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)), "{refused:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn expectations_pin_the_owner(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let (mut authenticator, passkey) = enrol(&ada).await?;
    assert!(AuthenticationExpectation::owner(&ada).matches(&passkey));
    assert!(AuthenticationExpectation::owner_type("user").matches(&passkey));
    assert!(!AuthenticationExpectation::owner_type("client").matches(&passkey));
    assert_eq!(passkey.owner(), ModelRef::new("user", ada.id));

    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let expect = AuthenticationExpectation::owner_type("client");
    let refused = passkeys()
        .await?
        .authenticate(&authenticator.assert(&options, true, None)?, Some(&expect))
        .await;
    assert!(matches!(refused, Err(PasskeysError::CredentialNotFound)), "{refused:?}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_user_handle_is_minted_once_and_kept(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let first = HasPasskeys::passkey_user_handle(&ada).await?;
    let second = HasPasskeys::passkey_user_handle(&ada).await?;
    assert_eq!(first, second);
    assert_eq!(first.len(), 43);
    let stored: Option<Option<String>> = laravel::db::table("users")
        .filter(laravel::db::col("id").eq(ada.id))
        .value("passkey_user_handle")
        .await?;
    assert_eq!(stored.flatten(), Some(first.clone()));
    assert_eq!(User::passkey_owner_handle(ada.id).await?, Some(first));
    assert_eq!(User::passkey_owner_handle(999_999).await?, None);
    assert_eq!(HasPasskeys::passkey_user_name(&ada), "ada@example.com");
    assert_eq!(HasPasskeys::passkey_display_name(&ada), "Ada");

    let nameless = create!(User {}).await?;
    assert_eq!(HasPasskeys::passkey_user_name(&nameless), nameless.id.to_string());
    assert_eq!(HasPasskeys::passkey_display_name(&nameless), nameless.id.to_string());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_trait_verbs_run_the_ceremonies(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let options = ada
        .passkey_registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let passkey = ada
        .register_passkey(&authenticator.register(&options, false)?, Some("Key"))
        .await?;
    let options = ada
        .passkey_authentication_options(AuthenticationOptionsOverrides::default())
        .await?;
    let signed_in = passkeys_for(&ada)
        .await?
        .authenticate(&authenticator.assert(&options, true, None)?)
        .await?;
    assert_eq!(signed_in.id, passkey.id);

    let resource = PasskeyResource::from(signed_in.clone());
    assert_eq!(resource.name.as_deref(), Some("Key"));
    assert_eq!(PasskeyResource::collection([&signed_in]).len(), 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_shipped_attestation_formats_are_listed(app: Application) -> laravel::Result<()> {
    let _ = &app;
    assert_eq!(
        passkeys().await?.attestation_formats().await?,
        vec!["none", "packed", "apple"]
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_factory_builds_usable_rows(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let owner = ModelRef::new("user", ada.id);
    let row = Passkey::factory()
        .rs256()
        .never_used()
        .for_owner(&owner, "aGFuZGxl")
        .with_credential_id("AAAA")
        .create()
        .await?;
    assert_eq!(row.sign_count, 0);
    assert_eq!(row.last_used_at, None);
    assert_eq!(row.credential_id_hash, Passkey::hash_credential_id("AAAA"));
    assert_eq!(row.raw_credential_id()?, vec![0, 0, 0]);
    assert!(row.public_key.starts_with("pAEDAzkBACBZAQ"));
    let found = Passkey::query()
        .filter(Passkey::for_user_handle("aGFuZGxl"))
        .filter(Passkey::only_trashed())
        .count()
        .await?;
    assert_eq!(found, 0);
    Ok(())
}

/// A passkey hard-deleted while its assertion was being verified is gone, never a counter
/// regression that still signs in (PHP's `refresh()` throws on the missing row).
#[laravel::test(app = common::create)]
async fn a_passkey_deleted_mid_sign_in_is_not_found(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada", "ada@example.com").await?;
    let mut row = Passkey::factory()
        .for_owner(&ModelRef::new("user", ada.id), "aGFuZGxl")
        .create()
        .await?;
    laravel::db::table("passkeys")
        .filter(laravel::db::col("id").eq(row.id))
        .delete()
        .await?;
    let advanced = row.advance_sign_count(row.sign_count + 1, false).await;
    assert!(
        matches!(advanced, Err(PasskeysError::CredentialNotFound)),
        "{advanced:?}"
    );
    Ok(())
}
