<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/passkeys-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=passkeys-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/passkeys-for-rust-laravel/main/art/hero.png" alt="Passkeys for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/passkeys-for-rust-laravel"><img src="https://img.shields.io/crates/v/passkeys-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/passkeys-for-rust-laravel"><img src="https://img.shields.io/docsrs/passkeys-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/passkeys-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/passkeys-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/passkeys-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/passkeys-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=passkeys-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Passkeys for Rust Laravel

Passkeys (WebAuthn) for Laravel Rust: registration and sign-in ceremonies verified to the spec,
`none`, `packed` and Apple attestation behind a configurable trust ladder, single-use challenges
bound to their ceremony, and signature counters that only move forward. The Rust twin of
[passkeys-for-laravel](https://github.com/roundly-consulting/passkeys-for-laravel).

## Installation

Requires Rust 1.99 and Laravel Rust 0.4.

```bash
cargo add passkeys-for-rust-laravel
cargo add crypto-for-rust-laravel   # only for a custom attestation format (AuthenticatorData)
```

The crate's `sqlite`, `postgres` and `mysql` features are for its standalone builds, tests and
docs.rs only: your app's own `laravel-rust` driver feature (`database-postgres`, `database-mysql` or
`database-sqlite`) completes the build. Owners keyed by UUID or ULID enable one feature in
`Cargo.toml` and set the same type in `PASSKEYS_KEY_TYPE` (`uuid` or `ulid`); the boot stops when
the two differ:

```toml
passkeys-for-rust-laravel = { version = "0.2", features = ["uuid-keys"] } # or "ulid-keys"
```

Add the user-handle column to your users table with `schema::passkey_user_handle(table)`, and set
`PASSKEYS_RP_ID` and `PASSKEYS_ORIGINS` (for example `example.com` and `https://example.com`).

## Usage

Mark the model, register the provider, then run the two ceremonies:

```rust
use passkeys_for_rust_laravel::{
    AuthenticationOptionsOverrides, AuthenticationResponse, HasPasskeys, PasskeysServiceProvider,
    RegistrationOptionsOverrides, RegistrationResponse, SoftDeletable, passkeys, passkeys_for,
};

impl HasPasskeys for User {}
impl SoftDeletable for User {} // or `const DELETED_AT: Option<&'static str> = Some("deleted_at");`

Application::configure().with_providers(|providers| {
    providers.add(PasskeysServiceProvider::new().owner::<User>());
});

// Registration: send the options to navigator.credentials.create(), post its answer back.
let options = passkeys_for(&user).await?.registration_options(RegistrationOptionsOverrides::default()).await?;
let response = RegistrationResponse::from_value(&body)?;
let passkey = passkeys_for(&user).await?.register(&response, Some("Laptop")).await?;

// Sign-in with any discoverable passkey: options for navigator.credentials.get(), then verify.
let options = passkeys().await?.authentication_options(None, AuthenticationOptionsOverrides::default()).await?;
let response = AuthenticationResponse::from_value(&body)?;
let passkey = passkeys().await?.authenticate(&response, None).await?;
let owner = passkey.owner(); // log this user in
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/passkeys-for-rust-laravel](https://roundly-consulting.com/open-source/docs/passkeys-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=passkeys-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=passkeys-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=passkeys-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
