use std::sync::Arc;

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm, constant_time_equals};

use super::verify_registration::assert_flags;
use super::{assert_origin, challenge_store};
use crate::challenges::ChallengeStore;
use crate::config::PasskeySettings;
use crate::data::{AuthenticationExpectation, AuthenticationResponse, ChallengeData, ClientData};
use crate::enums::{CeremonyType, SignCountPolicy};
use crate::error::{AuthenticatorDataProblem, ChallengeProblem, ClientDataProblem, PasskeysError, Result};
use crate::events::{PasskeyAuthenticated, PasskeySignCountRegressed};
use crate::models::Passkey;
use crate::owners::{PasskeyOwners, owners};
use crate::support::{credential_crypto, rows};

/// Finishes a sign-in (WebAuthn §7.2): finds the live passkey, checks its owner still holds it,
/// checks the client data, takes the ceremony's challenge (single use) and its binding, checks
/// origin, relying party and flags, verifies the signature, moves the counter forward in one
/// conditional write and dispatches [`PasskeyAuthenticated`].
///
/// Every "this passkey can't sign in here" outcome is the same
/// [`CredentialNotFound`](PasskeysError::CredentialNotFound), so a probe learns nothing.
#[derive(Clone)]
pub struct VerifyAuthentication {
    settings: PasskeySettings,
    challenges: Arc<dyn ChallengeStore>,
    owners: Arc<PasskeyOwners>,
}

impl VerifyAuthentication {
    /// The action under `settings`, with `challenges` and the registered `owners`.
    pub fn new(settings: PasskeySettings, challenges: Arc<dyn ChallengeStore>, owners: Arc<PasskeyOwners>) -> Self {
        Self {
            settings,
            challenges,
            owners,
        }
    }

    /// The action of the running application.
    ///
    /// # Errors
    ///
    /// Invalid settings, or no challenge store or owner registry bound.
    pub async fn from_container() -> Result<Self> {
        Ok(Self::new(
            PasskeySettings::current()?,
            challenge_store().await?,
            owners().await?,
        ))
    }

    /// Verifies `response`, optionally only for the `expect`ed owner.
    ///
    /// # Errors
    ///
    /// The first check that fails, with the PHP twin's verdict.
    pub async fn execute(
        &self,
        response: &AuthenticationResponse,
        expect: Option<&AuthenticationExpectation>,
    ) -> Result<Passkey> {
        let settings = &self.settings;
        let rp_id = settings.require_rp_id()?;
        let origins = settings.require_origins()?;

        let mut passkey = locate_credential(response).await?;
        if !self.owners.holds(&passkey).await? {
            return Err(PasskeysError::CredentialNotFound);
        }
        if expect.is_some_and(|expect| !expect.matches(&passkey)) {
            return Err(PasskeysError::CredentialNotFound);
        }

        let client_data = ClientData::from_json(&response.client_data_json)?;
        if client_data.type_ != "webauthn.get" {
            return Err(ClientDataProblem::WrongType("webauthn.get".to_owned()).into());
        }
        let challenge = self
            .challenges
            .pull(response.ceremony_id.as_deref().unwrap_or_default())
            .await?
            .ok_or(PasskeysError::ChallengeExpired)?;
        if challenge.type_ != CeremonyType::Authentication {
            return Err(ChallengeProblem::CeremonyType.into());
        }
        if !constant_time_equals(challenge.challenge.as_bytes(), client_data.challenge.as_bytes()) {
            return Err(ChallengeProblem::Challenge.into());
        }
        assert_bound_to_ceremony(&passkey, &challenge, response)?;
        assert_origin(&client_data, origins, settings.allow_cross_origin)?;

        let digest = Digest::new(HashAlgorithm::Sha256);
        let parsed = credential_crypto::authenticator_data(&response.authenticator_data)?;
        if !constant_time_equals(digest.raw(rp_id), parsed.rp_id_hash) {
            return Err(PasskeysError::RpIdMismatch);
        }
        assert_flags(&parsed, challenge.user_verification)?;
        if parsed.flags.backup_eligible != passkey.backup_eligible {
            return Err(AuthenticatorDataProblem::BackupEligibilityChanged.into());
        }

        let key = credential_crypto::stored_public_key(&passkey.public_key)?;
        let signed_data = [
            response.authenticator_data.as_slice(),
            &digest.raw(&response.client_data_json),
        ]
        .concat();
        if !credential_crypto::verify(&key, &signed_data, &response.signature) {
            return Err(PasskeysError::SignatureInvalid);
        }

        self.reconcile_sign_count(&mut passkey, i64::from(parsed.sign_count), parsed.flags.backup_state)
            .await?;
        PasskeyAuthenticated {
            passkey: passkey.clone(),
        }
        .dispatch()
        .await?;
        Ok(passkey)
    }

    async fn reconcile_sign_count(&self, passkey: &mut Passkey, received: i64, backup_state: bool) -> Result<()> {
        if passkey.advance_sign_count(received, backup_state).await? {
            return Ok(());
        }
        if passkey.trashed() {
            return Err(PasskeysError::CredentialNotFound);
        }
        let stored = passkey.sign_count;
        if self.settings.sign_count_policy == SignCountPolicy::Reject {
            return Err(PasskeysError::SignCountRegression { stored, received });
        }
        PasskeySignCountRegressed {
            passkey: passkey.clone(),
            stored,
            received,
        }
        .dispatch()
        .await?;
        passkey.record_usage(backup_state).await?;
        Ok(())
    }
}

/// The live passkey of the response's credential id; a user handle, when sent, must be its.
async fn locate_credential(response: &AuthenticationResponse) -> Result<Passkey> {
    let credential_id = base64url::encode(&response.raw_id);
    let passkey = rows::passkeys()
        .filter(Passkey::for_credential_id(&credential_id))
        .first()
        .await?
        .ok_or(PasskeysError::CredentialNotFound)?;
    if let Some(user_handle) = &response.user_handle
        && !constant_time_equals(
            passkey.user_handle.as_bytes(),
            base64url::encode(user_handle).as_bytes(),
        )
    {
        return Err(PasskeysError::CredentialNotFound);
    }
    Ok(passkey)
}

/// A discoverable ceremony needs the user handle back; a bound one, the bound user's passkey,
/// and one of the passkeys it offered.
fn assert_bound_to_ceremony(
    passkey: &Passkey,
    challenge: &ChallengeData,
    response: &AuthenticationResponse,
) -> Result<()> {
    if challenge.user_handle.is_none() && response.user_handle.is_none() {
        return Err(PasskeysError::CredentialNotFound);
    }
    if let Some(bound) = &challenge.user_handle
        && !constant_time_equals(bound.as_bytes(), passkey.user_handle.as_bytes())
    {
        return Err(PasskeysError::CredentialNotFound);
    }
    if !challenge.allowed_credential_hashes.is_empty()
        && !challenge
            .allowed_credential_hashes
            .contains(&passkey.credential_id_hash)
    {
        return Err(PasskeysError::CredentialNotFound);
    }
    Ok(())
}
