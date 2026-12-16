//! The host-model trait (the PHP `HasPasskeys` + `InteractsWithPasskeys`): one line,
//! `impl HasPasskeys for User {}`, plus `.owner::<User>()` on the provider. Every verb goes
//! through [`passkeys()`](crate::passkeys), so a fake records calls made here too.

use std::future::Future;

use laravel::model::Model;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::database::SoftDeletable;
use serde::Serialize;

use crate::config::PasskeySettings;
use crate::data::{
    AuthenticationOptionsOverrides, CreationOptions, RegistrationOptionsOverrides, RegistrationResponse, RequestOptions,
};
use crate::error::Result;
use crate::handle::passkeys;
use crate::keys::HostKey;
use crate::models::Passkey;
use crate::support::{php, user_handle};

/// A model that owns passkeys: a model keyed by the build's [`HostKey`] (an integer, or a UUID /
/// ULID with the `uuid-keys` / `ulid-keys` feature) with a user-handle column (add it with
/// [`schema::passkey_user_handle`](crate::schema::passkey_user_handle)).
///
/// The defaults read the handle from `PASSKEYS_USER_HANDLE_COLUMN` (minting one on first use),
/// and the names from the model's serialized `PASSKEYS_USER_NAME_ATTRIBUTE` and
/// `PASSKEYS_USER_DISPLAY_NAME_ATTRIBUTE` fields. Override any of them.
///
/// It is also [`SoftDeletable`](crate::SoftDeletable) (re-exported from the toolkit): when its
/// `DELETED_AT` names a column, a trashed owner can't sign in, as PHP's `SoftDeletes` scope hides
/// it.
pub trait HasPasskeys: Model<Key = HostKey> + SoftDeletable + Serialize + Send + Sync + 'static {
    /// The WebAuthn user handle: the stored one, or a new random one (`PASSKEYS_USER_HANDLE_BYTES`,
    /// base64url) written only when the column is still empty, so two concurrent first calls
    /// agree on one handle.
    fn passkey_user_handle(&self) -> impl Future<Output = Result<String>> + Send {
        let id = *Self::META.key.get(self);
        async move { user_handle::ensure(Self::META.table, Self::META.connection, Self::META.key.name(), id).await }
    }

    /// The account name an authenticator shows (`PASSKEYS_USER_NAME_ATTRIBUTE`, else the key).
    fn passkey_user_name(&self) -> String {
        let attribute =
            PasskeySettings::current().map_or_else(|_| "email".to_owned(), |settings| settings.user_name_attribute);
        attribute_of(self, &attribute).unwrap_or_else(|| Self::META.key.get(self).to_string())
    }

    /// The display name an authenticator shows (`PASSKEYS_USER_DISPLAY_NAME_ATTRIBUTE`, else the
    /// account name).
    fn passkey_display_name(&self) -> String {
        let attribute = PasskeySettings::current()
            .map_or_else(|_| "name".to_owned(), |settings| settings.user_display_name_attribute);
        attribute_of(self, &attribute).unwrap_or_else(|| self.passkey_user_name())
    }

    /// The handle stored for the owner `id` (`None`: no such owner, or a soft-deleted one; an
    /// empty column reads as `""`). Sign-in compares it with the passkey's, so a passkey whose
    /// owner since changed its handle stops working.
    fn passkey_owner_handle(id: HostKey) -> impl Future<Output = Result<Option<String>>> + Send {
        user_handle::stored(
            Self::META.table,
            Self::META.connection,
            Self::META.key.name(),
            <Self as SoftDeletable>::DELETED_AT,
            id,
        )
    }

    /// The owner's live passkeys, newest first.
    fn passkeys(&self) -> impl Future<Output = Result<Vec<Passkey>>> + Send {
        async move { passkeys().await?.list(self).await }
    }

    /// Whether the owner has a live passkey.
    fn has_passkeys(&self) -> impl Future<Output = Result<bool>> + Send {
        async move { passkeys().await?.exists(self).await }
    }

    /// How many live passkeys the owner has.
    fn passkey_count(&self) -> impl Future<Output = Result<u64>> + Send {
        async move { passkeys().await?.count(self).await }
    }

    /// Starts a registration.
    fn passkey_registration_options(
        &self,
        overrides: RegistrationOptionsOverrides,
    ) -> impl Future<Output = Result<CreationOptions>> + Send {
        async move { passkeys().await?.registration_options(self, overrides).await }
    }

    /// Finishes a registration.
    fn register_passkey(
        &self,
        response: &RegistrationResponse,
        name: Option<&str>,
    ) -> impl Future<Output = Result<Passkey>> + Send {
        async move { passkeys().await?.register(self, response, name).await }
    }

    /// Starts a sign-in bound to this owner (its passkeys in `allowCredentials`).
    fn passkey_authentication_options(
        &self,
        overrides: AuthenticationOptionsOverrides,
    ) -> impl Future<Output = Result<RequestOptions>> + Send {
        async move { passkeys().await?.authentication_options(Some(self), overrides).await }
    }
}

/// What a ceremony needs from an owner, object-safe (every [`HasPasskeys`] model is one).
#[async_trait]
pub trait PasskeyUser: Send + Sync {
    /// The owner's morph name.
    fn passkey_owner_type(&self) -> &str;

    /// The owner's key.
    fn passkey_owner_key(&self) -> HostKey;

    /// The WebAuthn user handle.
    async fn passkey_user_handle(&self) -> Result<String>;

    /// The account name.
    fn passkey_user_name(&self) -> String;

    /// The display name.
    fn passkey_display_name(&self) -> String;
}

#[async_trait]
impl<T: HasPasskeys> PasskeyUser for T {
    fn passkey_owner_type(&self) -> &str {
        T::META.morph
    }

    fn passkey_owner_key(&self) -> HostKey {
        *T::META.key.get(self)
    }

    async fn passkey_user_handle(&self) -> Result<String> {
        HasPasskeys::passkey_user_handle(self).await
    }

    fn passkey_user_name(&self) -> String {
        HasPasskeys::passkey_user_name(self)
    }

    fn passkey_display_name(&self) -> String {
        HasPasskeys::passkey_display_name(self)
    }
}

/// A serialized attribute as PHP's `(string)` cast reads it; `None` for a missing or null one.
fn attribute_of(model: &impl Serialize, attribute: &str) -> Option<String> {
    let value = serde_json::to_value(model).ok()?;
    php::string(value.get(attribute))
}
