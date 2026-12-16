//! An owner model on a non-default connection keeps its user handle on that connection, as the
//! PHP twin's model query does.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::config::database::ConnectionConfig;
use laravel::db::{self, col};
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use passkeys_for_rust_laravel::testing::VirtualAuthenticator;
use passkeys_for_rust_laravel::{
    AuthenticationOptionsOverrides, HasPasskeys, PasskeysServiceProvider, RegistrationOptionsOverrides, SoftDeletable,
    passkeys, passkeys_for,
};

/// A user stored on a second connection.
#[model(table = "users", morph = "remote_user", connection = "secondary")]
pub struct RemoteUser {
    /// The key.
    pub id: i64,
    /// The name.
    pub name: Option<String>,
    /// The email.
    pub email: Option<String>,
    /// The WebAuthn user handle.
    pub passkey_user_handle: Option<String>,
    /// Created.
    pub created_at: Option<Timestamp>,
    /// Updated.
    pub updated_at: Option<Timestamp>,
}

impl HasPasskeys for RemoteUser {}
impl SoftDeletable for RemoteUser {}

fn create() -> Application {
    common::configure_using(PasskeysServiceProvider::new().owner::<RemoteUser>(), &[]).create()
}

/// A second database with every table: in memory on SQLite, a database of its own on PostgreSQL.
async fn secondary(app: &Application) -> laravel::Result<()> {
    let url = match std::env::var("DATABASE_URL") {
        Ok(base) if !common::on_sqlite()? => {
            // Outside the test's transaction: CREATE DATABASE can't run inside one.
            let admin = laravel::db::manager().connect(ConnectionConfig::new(base.clone()))?;
            admin
                .query("drop database if exists passkeys_secondary with (force)")
                .statement()
                .await?;
            admin.query("create database passkeys_secondary").statement().await?;
            let (server, _) = base.rsplit_once('/').expect("a database URL");
            format!("{server}/passkeys_secondary")
        }
        _ => "sqlite::memory:".to_owned(),
    };
    laravel::db::manager().add_connection("secondary", ConnectionConfig::new(url));
    app.command("migrate --database=secondary --force")
        .await
        .assert_successful();
    Ok(())
}

#[laravel::test(app = create)]
async fn an_owner_on_another_connection_registers_and_signs_in(app: Application) -> laravel::Result<()> {
    secondary(&app).await?;
    let ada = create!(RemoteUser {
        name: Some("Ada".to_owned()),
        email: Some("ada@example.com".to_owned()),
    })
    .await?;

    let mut authenticator = VirtualAuthenticator::es256(None, None)?;
    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let response = authenticator.register(&options, true)?;
    let passkey = passkeys_for(&ada).await?.register(&response, None).await?;

    let stored: Option<Option<String>> = db::table("users")
        .connection("secondary")
        .filter(col("id").eq(ada.id))
        .value("passkey_user_handle")
        .await?;
    assert_eq!(stored.flatten().as_deref(), Some(passkey.user_handle.as_str()));

    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let response = authenticator.assert(&options, true, None)?;
    let signed_in = passkeys().await?.authenticate(&response, None).await?;
    assert_eq!(signed_in.id, passkey.id);
    Ok(())
}
