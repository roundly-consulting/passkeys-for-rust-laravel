//! Host fixtures: users and API clients as passkey owners, soft-deleting members, and the test
//! application.

#![allow(dead_code)]

use laravel::foundation::ApplicationBuilder;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use passkeys_for_rust_laravel::{HasPasskeys, PasskeysServiceProvider, SoftDeletable};

laravel::db::migrations!(pub fn fixture_migrations = "tests/migrations");

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

#[model(table = "users", morph = "user")]
pub struct User {
    pub id: i64,
    pub name: Option<String>,
    pub email: Option<String>,
    pub passkey_user_handle: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl HasPasskeys for User {}
impl SoftDeletable for User {}

#[model(table = "clients", morph = "client")]
pub struct Client {
    pub id: i64,
    pub name: Option<String>,
    pub email: Option<String>,
    pub passkey_user_handle: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl HasPasskeys for Client {}
impl SoftDeletable for Client {}

#[model(table = "members", morph = "member")]
pub struct Member {
    pub id: i64,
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

/// The provider with every owner type.
pub fn provider() -> PasskeysServiceProvider {
    PasskeysServiceProvider::new()
        .owner::<User>()
        .owner::<Client>()
        .owner::<Member>()
}

/// The database environment: `DB_CONNECTION` / `DATABASE_URL` pass through (the PostgreSQL leg).
pub fn database_env() -> Vec<(String, String)> {
    vec![
        (
            "DB_CONNECTION".to_owned(),
            std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
        ),
        (
            "DATABASE_URL".to_owned(),
            std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
        ),
    ]
}

/// The relying party every test runs as.
pub const BASE_ENV: &[(&str, &str)] = &[
    ("PASSKEYS_RP_ID", "example.com"),
    ("PASSKEYS_RP_NAME", "Example"),
    ("PASSKEYS_ORIGINS", "https://example.com"),
];

/// The test application with extra environment (over [`BASE_ENV`]).
pub fn configure_with(envs: &[(&str, &str)]) -> ApplicationBuilder {
    configure_using(provider(), envs)
}

pub fn configure_using(provider: PasskeysServiceProvider, envs: &[(&str, &str)]) -> ApplicationBuilder {
    configure_without_refresh(provider, envs).refresh_database()
}

/// The test application without the per-test transaction (a test that runs DDL on MySQL).
pub fn configure_without_refresh(provider: PasskeysServiceProvider, envs: &[(&str, &str)]) -> ApplicationBuilder {
    let mut all = database_env();
    all.extend(
        BASE_ENV
            .iter()
            .chain(envs)
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    );
    testing_for_rust_laravel::app::configure(DIR, provider)
        .with_envs(all)
        .with_migrations(fixture_migrations())
}

pub fn configure() -> ApplicationBuilder {
    configure_with(&[])
}

pub fn create() -> Application {
    configure().create()
}

pub async fn user(name: &str, email: &str) -> laravel::Result<User> {
    create!(User {
        name: Some(name.to_owned()),
        email: Some(email.to_owned()),
    })
    .await
}

pub async fn user_with_handle(handle: &str) -> laravel::Result<User> {
    create!(User {
        name: Some("Ada".to_owned()),
        email: Some(format!("{handle}@example.com")),
        passkey_user_handle: Some(handle.to_owned()),
    })
    .await
}

pub async fn client_with_handle(handle: &str) -> laravel::Result<Client> {
    create!(Client {
        name: Some("Acme".to_owned()),
        email: Some("acme@example.com".to_owned()),
        passkey_user_handle: Some(handle.to_owned()),
    })
    .await
}

/// Whether the suite runs on SQLite (the golden-producing driver).
pub fn on_sqlite() -> laravel::Result<bool> {
    Ok(laravel::db::default_connection()?.driver() == laravel::db::Driver::Sqlite)
}
