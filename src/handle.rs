//! The facade stand-in: everything resolves the [`PasskeysApi`] contract from the container, so a
//! swapped-in [`PasskeysFake`](crate::PasskeysFake) sees every call.

use std::fmt;
use std::sync::Arc;

use crate::contract::PasskeysApi;
use crate::data::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, AuthenticationResponse, CreationOptions,
    RegistrationOptionsOverrides, RegistrationResponse, RequestOptions,
};
use crate::error::Result;
use crate::models::Passkey;
use crate::traits::PasskeyUser;

/// The package's API, as registered in the container: the manager, or a fake in tests.
///
/// # Errors
///
/// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside an
/// application, or when the provider isn't registered.
pub async fn passkeys() -> Result<Arc<dyn PasskeysApi>> {
    Ok(Arc::from(
        package_toolkit_for_rust_laravel::app::resolve::<dyn PasskeysApi>().await?,
    ))
}

/// The API scoped to one user (the PHP `Passkeys::for($user)`).
///
/// # Errors
///
/// When the provider isn't registered.
pub async fn passkeys_for(user: &dyn PasskeyUser) -> Result<UserPasskeys<'_>> {
    Ok(UserPasskeys {
        api: passkeys().await?,
        user,
    })
}

/// One user's passkeys and ceremonies.
pub struct UserPasskeys<'a> {
    api: Arc<dyn PasskeysApi>,
    user: &'a dyn PasskeyUser,
}

impl fmt::Debug for UserPasskeys<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UserPasskeys")
            .field("owner_type", &self.user.passkey_owner_type())
            .field("owner_key", &self.user.passkey_owner_key())
            .finish_non_exhaustive()
    }
}

impl UserPasskeys<'_> {
    /// Starts a registration.
    ///
    /// # Errors
    ///
    /// As [`PasskeysApi::registration_options`].
    pub async fn registration_options(&self, overrides: RegistrationOptionsOverrides) -> Result<CreationOptions> {
        self.api.registration_options(self.user, overrides).await
    }

    /// Finishes a registration.
    ///
    /// # Errors
    ///
    /// As [`PasskeysApi::register`].
    pub async fn register(&self, response: &RegistrationResponse, name: Option<&str>) -> Result<Passkey> {
        self.api.register(self.user, response, name).await
    }

    /// Starts a sign-in bound to this user.
    ///
    /// # Errors
    ///
    /// As [`PasskeysApi::authentication_options`].
    pub async fn authentication_options(&self, overrides: AuthenticationOptionsOverrides) -> Result<RequestOptions> {
        self.api.authentication_options(Some(self.user), overrides).await
    }

    /// Finishes a sign-in that must be one of this user's passkeys.
    ///
    /// # Errors
    ///
    /// As [`PasskeysApi::authenticate`].
    pub async fn authenticate(&self, response: &AuthenticationResponse) -> Result<Passkey> {
        let expect = AuthenticationExpectation::for_user(self.user);
        self.api.authenticate(response, Some(&expect)).await
    }

    /// The live passkeys, newest first.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn list(&self) -> Result<Vec<Passkey>> {
        self.api.list(self.user).await
    }

    /// The live passkey `id`.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn find(&self, id: i64) -> Result<Option<Passkey>> {
        self.api.find(self.user, id).await
    }

    /// How many live passkeys.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn count(&self) -> Result<u64> {
        self.api.count(self.user).await
    }

    /// Whether there is a live passkey.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn exists(&self) -> Result<bool> {
        self.api.exists(self.user).await
    }

    /// Renames the passkey `id`.
    ///
    /// # Errors
    ///
    /// [`CredentialNotFound`](crate::PasskeysError::CredentialNotFound) for a passkey that isn't
    /// this user's live one, or a database failure.
    pub async fn rename(&self, id: i64, name: &str) -> Result<Passkey> {
        self.api.rename(self.user, id, name).await
    }

    /// Revokes the passkey `id`.
    ///
    /// # Errors
    ///
    /// [`CredentialNotFound`](crate::PasskeysError::CredentialNotFound) for a passkey that isn't
    /// this user's live one, or a database failure.
    pub async fn revoke(&self, id: i64) -> Result<()> {
        self.api.revoke(self.user, id).await
    }
}
