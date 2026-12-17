# Changelog

All notable changes to `passkeys-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`) and the 0.2 releases of `package-toolkit-for-rust-laravel`,
  `crypto-for-rust-laravel` and `testing-for-rust-laravel`.
- **Breaking:** with `ulid-keys`, `HostKey` is the framework's `laravel::str::Ulid` (the toolkit's `LowerUlid` is
  gone). It still binds and stores lower case, as PHP's `HasUlids` writes it; mixed-case owner keys are still
  refused.

## 0.1.0 - 2026-12-16

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`); migrations take 0.3's `Transaction`.
- With `ulid-keys`, `HostKey` is the toolkit's `LowerUlid`: `authenticatable_id` is bound and
  stored lower case, as PHP's `HasUlids` writes it, so passkeys the PHP twin wrote match on
  PostgreSQL and SQLite. Owner models keyed by ULID declare `id: HostKey`; an upper-case spelling
  is still read as the same key.
- `HasPasskeys` builds on the toolkit's shared `SoftDeletable` (re-exported at the crate root)
  instead of its own `DELETED_AT` constant: move `const DELETED_AT` from `impl HasPasskeys` to
  `impl SoftDeletable for <Model>` (an empty `impl` for a model without soft deletes). A trashed
  owner still can't sign in.

### Fixed

- The README says UUID/ULID owners set `PASSKEYS_KEY_TYPE` as well as the `uuid-keys` / `ulid-keys` feature.
- In an application that doesn't register `PasskeysServiceProvider`, `PasskeySettings::current()` and the
  actions' `from_container()` return `InvalidConfiguration` instead of panicking.
- An owner model on a non-default connection (`#[model(connection = …)]`) reads and writes its user
  handle on that connection, so registration and sign-in work for it.
- `passkeys()`, the container lookups, `PasskeySettings::current()` and `PasskeysConfig::settings()`
  return an error outside an application instead of panicking; `PasskeysConfig::current()` gives the
  defaults there.
- A passkey hard-deleted while its assertion was verified fails with `CredentialNotFound` instead of signing in
  as a counter regression.
- The shipped roots' README describes the Rust crate, and `tests/roots.rs` pins every root's fingerprint.

### Added

- UUID and ULID owner keys (`PASSKEYS_KEY_TYPE=uuid|ulid`, as in PHP) with the `uuid-keys` /
  `ulid-keys` feature; `HostKey` and `host_key_type()` name the build's type, and a mismatched
  `PASSKEYS_KEY_TYPE` stops the boot. CI runs the string-key builds on SQLite and PostgreSQL.
- `ModelRef`, `RefKey` and `async_trait` re-exported at the crate root.
- Registration and sign-in ceremonies (WebAuthn §7.1 / §7.2) with the PHP twin's verdicts:
  challenge, origin, relying party, UP/UV/BE/BS flags, ES256 / RS256 / EdDSA, user handle.
- `none`, `packed` and `apple` attestation with the `ignore` / `self` / `basic` trust ladder,
  shipped Apple and Google roots, host anchors, AAGUID allow-list and clock skew.
- Single-use challenges in the cache, bound to their ceremony id.
- Forward-only signature counters with the `flag` and `reject` policies.
- `passkeys` table and model with its factory, `HasPasskeys` host trait, events, resource,
  fake and a `testing` feature with a virtual authenticator.
