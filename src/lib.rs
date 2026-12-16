//! Passkeys (WebAuthn) for Laravel Rust, the twin of `passkeys-for-laravel`: registration and
//! sign-in ceremonies, `none` / `packed` / `apple` attestation with a trust ladder, single-use
//! challenges bound to their ceremony, and signature counters that only move forward.
//!
//! The public API comes in three layers that run the same code:
//!
//! - [`passkeys()`] and [`passkeys_for()`]: the facade stand-in, resolving the [`PasskeysApi`]
//!   contract from the container (a test can swap in [`PasskeysFake`]);
//! - [`PasskeysManager`]: the contract's implementation, for dependency injection;
//! - [`actions`]: the use cases themselves.
//!
//! Register the provider with every model that owns passkeys:
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(PasskeysServiceProvider::new().owner::<User>());
//! });
//! ```

pub mod actions;
pub mod attestation;
mod challenges;
mod config;
mod contract;
pub mod data;
mod enums;
mod error;
mod events;
mod fake;
mod handle;
mod keys;
mod manager;
mod models;
mod owners;
mod provider;
mod resource;
pub mod schema;
mod support;
#[cfg(feature = "testing")]
pub mod testing;
mod traits;

pub use challenges::{CacheChallengeStore, ChallengeStore};
pub use config::{MAX_ATTESTATION_CLOCK_SKEW, PasskeySettings, PasskeysConfig, SUPPORTED_ALGORITHMS};
pub use contract::PasskeysApi;
pub use data::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, AuthenticationResponse, ChallengeData, CreationOptions,
    CredentialDescriptor, RegistrationOptionsOverrides, RegistrationResponse, RequestOptions,
};
pub use enums::{
    AttestationConveyance, AttestationTrust, AttestationType, AuthenticatorAttachment, CeremonyType, ResidentKey,
    SignCountPolicy, UserVerification,
};
pub use error::{
    AlgorithmProblem, AttestationProblem, AuthenticatorDataProblem, ChallengeProblem, ClientDataProblem,
    ConfigurationProblem, OriginProblem, PasskeysError, Result, UntrustedProblem,
};
pub use events::{PasskeyAuthenticated, PasskeyRegistered, PasskeyRenamed, PasskeyRevoked, PasskeySignCountRegressed};
pub use fake::{PasskeysFake, RecordedAuthentication, RecordedRegistration};
pub use handle::{UserPasskeys, passkeys, passkeys_for};
pub use keys::{HostKey, host_key_type};
pub use manager::PasskeysManager;
pub use models::{Passkey, PasskeyFactory, Transports};
pub use owners::PasskeyOwners;
pub use provider::PasskeysServiceProvider;
pub use resource::PasskeyResource;
pub use traits::{HasPasskeys, PasskeyUser};

/// For your own [`ChallengeStore`].
pub use package_toolkit_for_rust_laravel::async_trait;
/// The host-model soft-delete hook every [`HasPasskeys`] owner implements.
pub use package_toolkit_for_rust_laravel::database::SoftDeletable;
pub use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

/// The translation namespace: `passkeys::errors.signature_invalid`.
pub const NAMESPACE: &str = "passkeys";

/// The AAGUID of an authenticator as its canonical UUID string (`None`: absent, not 16 bytes, or
/// all zeros).
pub fn format_aaguid(raw: Option<&[u8]>) -> Option<String> {
    support::aaguid::format(raw)
}
