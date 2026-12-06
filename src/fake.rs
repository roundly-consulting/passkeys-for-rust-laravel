//! The test double (the PHP `PasskeysFake`): swap it in, and ceremonies succeed or fail on cue
//! without an authenticator, while every call is recorded for assertions.
//!
//! ```ignore
//! let fake = Arc::new(PasskeysFake::new());
//! app.swap_as(fake.clone() as Arc<dyn PasskeysApi>);
//! ```

use std::sync::{Mutex, MutexGuard, PoisonError};

use crypto_for_rust_laravel::codec::base64url;
use package_toolkit_for_rust_laravel::async_trait;

use crate::actions::descriptor;
use crate::config::PasskeySettings;
use crate::contract::PasskeysApi;
use crate::data::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, AuthenticationResponse, CreationOptions,
    RegistrationOptionsOverrides, RegistrationResponse, RequestOptions,
};
use crate::error::{ClientDataProblem, PasskeysError, Result};
use crate::events::{PasskeyAuthenticated, PasskeyRegistered};
use crate::keys::HostKey;
use crate::manager::PasskeysManager;
use crate::models::Passkey;
use crate::owners::owners;
use crate::support::rows;
use crate::traits::PasskeyUser;

const CANNED_CEREMONY_ID: &str = "fake-ceremony";
const CANNED_CHALLENGE: &str = "ZmFrZS1jaGFsbGVuZ2UtMDAwMDAwMDAwMDAwMDAwMDA";

/// One recorded registration.
#[derive(Debug, Clone)]
pub struct RecordedRegistration {
    /// The owner's morph name.
    pub owner_type: String,
    /// The owner's key.
    pub owner_key: HostKey,
    /// The stored passkey.
    pub passkey: Passkey,
    /// The name it was given.
    pub name: Option<String>,
}

/// One recorded sign-in.
#[derive(Debug, Clone)]
pub struct RecordedAuthentication {
    /// The passkey that signed in (`None`: the sign-in failed).
    pub passkey: Option<Passkey>,
    /// Whether it succeeded.
    pub success: bool,
}

#[derive(Debug, Default)]
struct State {
    accepts_authentication: bool,
    registration_error: Option<PasskeysError>,
    authenticates_as: Option<Passkey>,
    registrations: Vec<RecordedRegistration>,
    authentications: Vec<RecordedAuthentication>,
    renames: Vec<(Passkey, String)>,
    revocations: Vec<Passkey>,
}

/// Records every call. Registration stores a real ES256 passkey for the user; sign-in returns
/// [`authenticates_as`](Self::authenticates_as), else the last registered passkey, else a new
/// one, as long as it is live, its owner holds it and it meets the expectation. Listing, finding,
/// renaming and revoking run the real code.
#[derive(Debug)]
pub struct PasskeysFake {
    state: Mutex<State>,
}

impl Default for PasskeysFake {
    fn default() -> Self {
        Self::new()
    }
}

impl PasskeysFake {
    /// A fake that accepts every registration and sign-in.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                accepts_authentication: true,
                ..State::default()
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registrations succeed (the default).
    pub fn accept_registration(&self) -> &Self {
        self.state().registration_error = None;
        self
    }

    /// Registrations fail with `error`.
    pub fn fail_registration_with(&self, error: PasskeysError) -> &Self {
        self.state().registration_error = Some(error);
        self
    }

    /// Sign-ins succeed (the default).
    pub fn accept_authentication(&self) -> &Self {
        self.state().accepts_authentication = true;
        self
    }

    /// Sign-ins fail with [`CredentialNotFound`](PasskeysError::CredentialNotFound).
    pub fn reject_authentication(&self) -> &Self {
        self.state().accepts_authentication = false;
        self
    }

    /// Sign-ins return `passkey` (and succeed).
    pub fn authenticates_as(&self, passkey: Passkey) -> &Self {
        let mut state = self.state();
        state.authenticates_as = Some(passkey);
        state.accepts_authentication = true;
        self
    }

    /// The recorded registrations.
    pub fn registrations(&self) -> Vec<RecordedRegistration> {
        self.state().registrations.clone()
    }

    /// The recorded sign-ins.
    pub fn authentications(&self) -> Vec<RecordedAuthentication> {
        self.state().authentications.clone()
    }

    fn failed_authentication(&self) -> PasskeysError {
        self.state().authentications.push(RecordedAuthentication {
            passkey: None,
            success: false,
        });
        PasskeysError::CredentialNotFound
    }

    /// Asserts a rename was recorded, of passkey `id` and to `name` when given.
    ///
    /// # Panics
    ///
    /// When none matches.
    #[track_caller]
    pub fn assert_renamed(&self, id: Option<i64>, name: Option<&str>) {
        let matched =
            self.state().renames.iter().any(|(passkey, renamed)| {
                id.is_none_or(|id| passkey.id == id) && name.is_none_or(|name| renamed == name)
            });
        assert!(matched, "Expected a matching passkey rename, but none was recorded.");
    }

    /// Asserts no rename was recorded.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_renamed(&self) {
        let count = self.state().renames.len();
        assert!(count == 0, "Expected no renames, but {count} were recorded.");
    }

    /// Asserts a revocation was recorded, of passkey `id` when given.
    ///
    /// # Panics
    ///
    /// When none matches.
    #[track_caller]
    pub fn assert_revoked(&self, id: Option<i64>) {
        let matched = self
            .state()
            .revocations
            .iter()
            .any(|passkey| id.is_none_or(|id| passkey.id == id));
        assert!(
            matched,
            "Expected a matching passkey revocation, but none was recorded."
        );
    }

    /// Asserts no revocation was recorded.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_revoked(&self) {
        let count = self.state().revocations.len();
        assert!(count == 0, "Expected no revocations, but {count} were recorded.");
    }

    /// Asserts a registration was recorded.
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_registered(&self) {
        assert!(
            !self.state().registrations.is_empty(),
            "Expected at least one registration, but none was recorded."
        );
    }

    /// Asserts a registration was recorded for `user`.
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_registered_for(&self, user: &dyn PasskeyUser) {
        let matched = self
            .state()
            .registrations
            .iter()
            .any(|registration| belongs_to(&registration.passkey, user));
        assert!(
            matched,
            "Expected a registration for the given user, but none was recorded."
        );
    }

    /// Asserts no registration was recorded.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_registered(&self) {
        let count = self.state().registrations.len();
        assert!(count == 0, "Expected no registrations, but {count} were recorded.");
    }

    /// Asserts a sign-in succeeded.
    ///
    /// # Panics
    ///
    /// When none did.
    #[track_caller]
    pub fn assert_authenticated(&self) {
        let matched = self.state().authentications.iter().any(|attempt| attempt.success);
        assert!(
            matched,
            "Expected at least one successful authentication, but none succeeded."
        );
    }

    /// Asserts a sign-in of `user` succeeded.
    ///
    /// # Panics
    ///
    /// When none did.
    #[track_caller]
    pub fn assert_authenticated_for(&self, user: &dyn PasskeyUser) {
        let matched = self.state().authentications.iter().any(|attempt| {
            attempt.success
                && attempt
                    .passkey
                    .as_ref()
                    .is_some_and(|passkey| belongs_to(passkey, user))
        });
        assert!(
            matched,
            "Expected a successful authentication for the given user, but none was recorded."
        );
    }

    /// Asserts a sign-in failed.
    ///
    /// # Panics
    ///
    /// When none did.
    #[track_caller]
    pub fn assert_authentication_failed(&self) {
        let matched = self.state().authentications.iter().any(|attempt| !attempt.success);
        assert!(matched, "Expected at least one failed authentication, but none failed.");
    }

    /// Asserts exactly `count` registrations were recorded.
    ///
    /// # Panics
    ///
    /// When the count differs.
    #[track_caller]
    pub fn assert_registration_count(&self, count: usize) {
        let actual = self.state().registrations.len();
        assert!(
            actual == count,
            "Expected {count} registration(s), but {actual} were recorded."
        );
    }

    /// Asserts exactly `count` sign-ins were recorded.
    ///
    /// # Panics
    ///
    /// When the count differs.
    #[track_caller]
    pub fn assert_authentication_count(&self, count: usize) {
        let actual = self.state().authentications.len();
        assert!(
            actual == count,
            "Expected {count} authentication(s), but {actual} were recorded."
        );
    }
}

fn belongs_to(passkey: &Passkey, user: &dyn PasskeyUser) -> bool {
    passkey.authenticatable_type == user.passkey_owner_type() && passkey.authenticatable_id == user.passkey_owner_key()
}

async fn descriptors(user: &dyn PasskeyUser) -> Result<Vec<crate::data::CredentialDescriptor>> {
    rows::owned(user).get().await?.iter().map(descriptor).collect()
}

#[async_trait]
impl PasskeysApi for PasskeysFake {
    async fn registration_options(
        &self,
        user: &dyn PasskeyUser,
        overrides: RegistrationOptionsOverrides,
    ) -> Result<CreationOptions> {
        let settings = PasskeySettings::current()?;
        let user_handle = user.passkey_user_handle().await?;
        Ok(CreationOptions {
            ceremony_id: CANNED_CEREMONY_ID.to_owned(),
            rp_id: "localhost".to_owned(),
            rp_name: "Fake".to_owned(),
            user_handle: base64url::decode(&user_handle).map_err(|_| ClientDataProblem::Malformed)?,
            user_name: user.passkey_user_name(),
            user_display_name: user.passkey_display_name(),
            challenge: CANNED_CHALLENGE.to_owned(),
            algorithms: settings.algorithms.clone(),
            timeout_ms: overrides.timeout_ms.unwrap_or(settings.timeout_ms),
            attestation: overrides.attestation.unwrap_or(settings.attestation),
            user_verification: overrides.user_verification.unwrap_or(settings.user_verification),
            exclude_credentials: descriptors(user).await?,
            resident_key: overrides.resident_key.unwrap_or(settings.resident_key),
            authenticator_attachment: overrides.authenticator_attachment,
        })
    }

    async fn register(&self, user: &dyn PasskeyUser, _: &RegistrationResponse, name: Option<&str>) -> Result<Passkey> {
        if let Some(error) = self.state().registration_error.clone() {
            return Err(error);
        }
        let user_handle = user.passkey_user_handle().await?;
        let owner_type = user.passkey_owner_type().to_owned();
        let owner_key = user.passkey_owner_key();
        let name = name.map(str::to_owned);
        let passkey = Passkey::factory()
            .es256()
            .state({
                let name = name.clone();
                move |passkey, _| {
                    passkey
                        .authenticatable_type(owner_type.clone())
                        .authenticatable_id(owner_key)
                        .user_handle(user_handle.clone())
                        .name(name.clone())
                        .last_used_at(None::<laravel::time::Timestamp>)
                }
            })
            .create()
            .await?;
        PasskeyRegistered {
            passkey: passkey.clone(),
        }
        .dispatch()
        .await?;
        self.state().registrations.push(RecordedRegistration {
            owner_type: user.passkey_owner_type().to_owned(),
            owner_key: user.passkey_owner_key(),
            passkey: passkey.clone(),
            name,
        });
        Ok(passkey)
    }

    async fn authentication_options(
        &self,
        user: Option<&dyn PasskeyUser>,
        overrides: AuthenticationOptionsOverrides,
    ) -> Result<RequestOptions> {
        let settings = PasskeySettings::current()?;
        let allow_credentials = match user {
            Some(user) => descriptors(user).await?,
            None => Vec::new(),
        };
        Ok(RequestOptions {
            ceremony_id: CANNED_CEREMONY_ID.to_owned(),
            rp_id: "localhost".to_owned(),
            challenge: CANNED_CHALLENGE.to_owned(),
            timeout_ms: overrides.timeout_ms.unwrap_or(settings.timeout_ms),
            user_verification: overrides.user_verification.unwrap_or(settings.user_verification),
            allow_credentials,
        })
    }

    async fn authenticate(
        &self,
        _: &AuthenticationResponse,
        expect: Option<&AuthenticationExpectation>,
    ) -> Result<Passkey> {
        let (accepts, chosen) = {
            let state = self.state();
            let chosen = state
                .authenticates_as
                .clone()
                .or_else(|| state.registrations.last().map(|last| last.passkey.clone()));
            (state.accepts_authentication, chosen)
        };
        if !accepts {
            return Err(self.failed_authentication());
        }
        let invented = chosen.is_none();
        let mut passkey = match chosen {
            Some(passkey) => passkey,
            None => Passkey::factory().es256().create().await?,
        };
        let active = rows::by_id(passkey.id).exists().await?;
        let holds = invented || owners().await?.holds(&passkey).await?;
        if !active || !holds || expect.is_some_and(|expect| !expect.matches(&passkey)) {
            return Err(self.failed_authentication());
        }
        passkey.record_usage(passkey.backup_state).await?;
        PasskeyAuthenticated {
            passkey: passkey.clone(),
        }
        .dispatch()
        .await?;
        self.state().authentications.push(RecordedAuthentication {
            passkey: Some(passkey.clone()),
            success: true,
        });
        Ok(passkey)
    }

    async fn list(&self, user: &dyn PasskeyUser) -> Result<Vec<Passkey>> {
        PasskeysManager.list(user).await
    }

    async fn find(&self, user: &dyn PasskeyUser, id: i64) -> Result<Option<Passkey>> {
        PasskeysManager.find(user, id).await
    }

    async fn count(&self, user: &dyn PasskeyUser) -> Result<u64> {
        PasskeysManager.count(user).await
    }

    async fn exists(&self, user: &dyn PasskeyUser) -> Result<bool> {
        PasskeysManager.exists(user).await
    }

    async fn rename(&self, user: &dyn PasskeyUser, id: i64, name: &str) -> Result<Passkey> {
        let renamed = PasskeysManager.rename(user, id, name).await?;
        self.state().renames.push((renamed.clone(), name.to_owned()));
        Ok(renamed)
    }

    async fn revoke(&self, user: &dyn PasskeyUser, id: i64) -> Result<()> {
        let owned = PasskeysManager
            .find(user, id)
            .await?
            .ok_or(PasskeysError::CredentialNotFound)?;
        PasskeysManager.revoke(user, id).await?;
        self.state().revocations.push(owned);
        Ok(())
    }

    async fn attestation_formats(&self) -> Result<Vec<String>> {
        PasskeysManager.attestation_formats().await
    }
}
