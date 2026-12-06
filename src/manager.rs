//! The contract's implementation: thin methods that each run one action.

use std::sync::Arc;

use package_toolkit_for_rust_laravel::async_trait;

use crate::actions::{
    GenerateAuthenticationOptions, GenerateRegistrationOptions, RenamePasskey, RevokePasskey, VerifyAuthentication,
    VerifyRegistration,
};
use crate::attestation::AttestationFormats;
use crate::contract::PasskeysApi;
use crate::data::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, AuthenticationResponse, CreationOptions,
    RegistrationOptionsOverrides, RegistrationResponse, RequestOptions,
};
use crate::error::{PasskeysError, Result};
use crate::models::Passkey;
use crate::support::rows;
use crate::traits::PasskeyUser;

/// The package's API (the PHP `PasskeyManager` + `UserPasskeys`), for dependency injection.
#[derive(Debug, Clone, Copy, Default)]
pub struct PasskeysManager;

#[async_trait]
impl PasskeysApi for PasskeysManager {
    async fn registration_options(
        &self,
        user: &dyn PasskeyUser,
        overrides: RegistrationOptionsOverrides,
    ) -> Result<CreationOptions> {
        GenerateRegistrationOptions::from_container()
            .await?
            .execute(user, overrides)
            .await
    }

    async fn register(
        &self,
        user: &dyn PasskeyUser,
        response: &RegistrationResponse,
        name: Option<&str>,
    ) -> Result<Passkey> {
        VerifyRegistration::from_container()
            .await?
            .execute(user, response, name)
            .await
    }

    async fn authentication_options(
        &self,
        user: Option<&dyn PasskeyUser>,
        overrides: AuthenticationOptionsOverrides,
    ) -> Result<RequestOptions> {
        GenerateAuthenticationOptions::from_container()
            .await?
            .execute(user, overrides)
            .await
    }

    async fn authenticate(
        &self,
        response: &AuthenticationResponse,
        expect: Option<&AuthenticationExpectation>,
    ) -> Result<Passkey> {
        VerifyAuthentication::from_container()
            .await?
            .execute(response, expect)
            .await
    }

    async fn list(&self, user: &dyn PasskeyUser) -> Result<Vec<Passkey>> {
        Ok(rows::passkeys()
            .filter(Passkey::owned_by(user.passkey_owner_type(), user.passkey_owner_key()))
            .order_by(Passkey::created_at.desc())
            .order_by(Passkey::id.desc())
            .get()
            .await?)
    }

    async fn find(&self, user: &dyn PasskeyUser, id: i64) -> Result<Option<Passkey>> {
        Ok(rows::owned(user).filter(Passkey::id.eq(id)).first().await?)
    }

    async fn count(&self, user: &dyn PasskeyUser) -> Result<u64> {
        Ok(rows::passkeys()
            .filter(Passkey::owned_by(user.passkey_owner_type(), user.passkey_owner_key()))
            .count()
            .await?)
    }

    async fn exists(&self, user: &dyn PasskeyUser) -> Result<bool> {
        Ok(rows::passkeys()
            .filter(Passkey::owned_by(user.passkey_owner_type(), user.passkey_owner_key()))
            .exists()
            .await?)
    }

    async fn rename(&self, user: &dyn PasskeyUser, id: i64, name: &str) -> Result<Passkey> {
        let passkey = self.find(user, id).await?.ok_or(PasskeysError::CredentialNotFound)?;
        RenamePasskey::new().execute(passkey, name).await
    }

    async fn revoke(&self, user: &dyn PasskeyUser, id: i64) -> Result<()> {
        let passkey = self.find(user, id).await?.ok_or(PasskeysError::CredentialNotFound)?;
        RevokePasskey::new().execute(passkey).await
    }

    async fn attestation_formats(&self) -> Result<Vec<String>> {
        let formats: Arc<AttestationFormats> =
            Arc::from(package_toolkit_for_rust_laravel::app::resolve::<AttestationFormats>().await?);
        Ok(formats.formats())
    }
}
