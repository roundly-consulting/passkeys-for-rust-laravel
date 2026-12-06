//! The README's usage example, run as written (a virtual authenticator plays the browser).

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};
use passkeys_for_rust_laravel::testing::VirtualAuthenticator;
use passkeys_for_rust_laravel::{
    AuthenticationOptionsOverrides, AuthenticationResponse, RegistrationOptionsOverrides, RegistrationResponse,
    passkeys, passkeys_for,
};

#[laravel::test(app = common::create)]
async fn the_readme_example_works(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let user = common::user("Ada", "ada@example.com").await?;
    let mut browser = VirtualAuthenticator::es256(None, None)?;

    // Registration: send the options to navigator.credentials.create(), post its answer back.
    let options = passkeys_for(&user)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let body = browser.register(&options, true)?.to_value();
    let response = RegistrationResponse::from_value(&body)?;
    let passkey = passkeys_for(&user).await?.register(&response, Some("Laptop")).await?;
    assert_eq!(passkey.name.as_deref(), Some("Laptop"));

    // Sign-in with any discoverable passkey: options for navigator.credentials.get(), then verify.
    let options = passkeys()
        .await?
        .authentication_options(None, AuthenticationOptionsOverrides::default())
        .await?;
    let body = browser.assert(&options, true, None)?.to_value();
    let response = AuthenticationResponse::from_value(&body)?;
    let passkey = passkeys().await?.authenticate(&response, None).await?;
    let owner = passkey.owner(); // log this user in
    assert_eq!(owner, ModelRef::new("user", RefKey::Int(user.id)));
    Ok(())
}
