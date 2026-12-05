//! The API contract (the PHP `PasskeyService` + `UserPasskeys`): what [`passkeys()`](crate::passkeys)
//! resolves, the manager implements and the fake records.

use package_toolkit_for_rust_laravel::async_trait;

use crate::data::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, AuthenticationResponse, CreationOptions,
    RegistrationOptionsOverrides, RegistrationResponse, RequestOptions,
};
use crate::error::Result;
use crate::models::Passkey;
use crate::traits::PasskeyUser;

/// The passkeys API.
#[async_trait]
pub trait PasskeysApi: Send + Sync {
    /// Starts a registration for `user`: stores a challenge and returns the options for
    /// `navigator.credentials.create()`.
    async fn registration_options(
        &self,
        user: &dyn PasskeyUser,
        overrides: RegistrationOptionsOverrides,
    ) -> Result<CreationOptions>;

    /// Verifies the browser's registration response and stores the passkey.
    async fn register(
        &self,
        user: &dyn PasskeyUser,
        response: &RegistrationResponse,
        name: Option<&str>,
    ) -> Result<Passkey>;

    /// Starts a sign-in: bound to `user` (its passkeys in `allowCredentials`), or discoverable
    /// (`None`: any passkey of this relying party, the user picks).
    async fn authentication_options(
        &self,
        user: Option<&dyn PasskeyUser>,
        overrides: AuthenticationOptionsOverrides,
    ) -> Result<RequestOptions>;

    /// Verifies the browser's sign-in response and returns the passkey that signed it, optionally
    /// only when it belongs to the `expect`ed owner.
    async fn authenticate(
        &self,
        response: &AuthenticationResponse,
        expect: Option<&AuthenticationExpectation>,
    ) -> Result<Passkey>;

    /// The user's live passkeys, newest first.
    async fn list(&self, user: &dyn PasskeyUser) -> Result<Vec<Passkey>>;

    /// The user's live passkey `id`.
    async fn find(&self, user: &dyn PasskeyUser, id: i64) -> Result<Option<Passkey>>;

    /// How many live passkeys the user has.
    async fn count(&self, user: &dyn PasskeyUser) -> Result<u64>;

    /// Whether the user has a live passkey.
    async fn exists(&self, user: &dyn PasskeyUser) -> Result<bool>;

    /// Renames the user's passkey `id`.
    async fn rename(&self, user: &dyn PasskeyUser, id: i64, name: &str) -> Result<Passkey>;

    /// Revokes the user's passkey `id`.
    async fn revoke(&self, user: &dyn PasskeyUser, id: i64) -> Result<()>;

    /// The attestation formats with a registered verifier.
    async fn attestation_formats(&self) -> Result<Vec<String>>;
}
