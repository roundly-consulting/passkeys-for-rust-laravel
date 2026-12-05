use std::sync::Arc;

use crypto_for_rust_laravel::codec::base64url;

use super::{ceremony_id, challenge, challenge_store, descriptor};
use crate::challenges::ChallengeStore;
use crate::config::PasskeySettings;
use crate::data::{ChallengeData, CreationOptions, RegistrationOptionsOverrides};
use crate::enums::CeremonyType;
use crate::error::{ClientDataProblem, Result};
use crate::support::rows;
use crate::traits::PasskeyUser;

/// Starts a registration: stores a challenge bound to the user and returns the options for
/// `navigator.credentials.create()`, excluding the user's existing passkeys.
#[derive(Clone)]
pub struct GenerateRegistrationOptions {
    settings: PasskeySettings,
    challenges: Arc<dyn ChallengeStore>,
}

impl GenerateRegistrationOptions {
    /// The action under `settings`, storing challenges in `challenges`.
    pub fn new(settings: PasskeySettings, challenges: Arc<dyn ChallengeStore>) -> Self {
        Self { settings, challenges }
    }

    /// The action of the running application.
    ///
    /// # Errors
    ///
    /// Invalid settings, or no challenge store bound.
    pub async fn from_container() -> Result<Self> {
        Ok(Self::new(PasskeySettings::current()?, challenge_store().await?))
    }

    /// Generates the options.
    ///
    /// # Errors
    ///
    /// No relying party id or origins configured, a stored credential id that isn't base64url,
    /// or a store failure.
    pub async fn execute(
        &self,
        user: &dyn PasskeyUser,
        overrides: RegistrationOptionsOverrides,
    ) -> Result<CreationOptions> {
        let settings = &self.settings;
        let rp_id = settings.require_rp_id()?.to_owned();
        settings.require_origins()?;
        let user_verification = overrides.user_verification.unwrap_or(settings.user_verification);
        let timeout_ms = overrides.timeout_ms.unwrap_or(settings.timeout_ms);
        let ceremony_id = ceremony_id()?;
        let challenge = challenge(settings.challenge_bytes)?;
        let user_handle = user.passkey_user_handle().await?;

        self.challenges
            .put(
                &ceremony_id,
                &ChallengeData {
                    challenge: challenge.clone(),
                    user_verification,
                    algorithms: settings.algorithms.clone(),
                    type_: CeremonyType::Registration,
                    user_handle: Some(user_handle.clone()),
                    allowed_credential_hashes: Vec::new(),
                },
                settings.challenge_ttl_for(timeout_ms),
            )
            .await?;

        let exclude_credentials = rows::owned(user)
            .get()
            .await?
            .iter()
            .map(descriptor)
            .collect::<Result<Vec<_>>>()?;

        Ok(CreationOptions {
            ceremony_id,
            rp_id,
            rp_name: settings.rp_name.clone(),
            user_handle: base64url::decode(&user_handle).map_err(|_| ClientDataProblem::Malformed)?,
            user_name: user.passkey_user_name(),
            user_display_name: user.passkey_display_name(),
            challenge,
            algorithms: settings.algorithms.clone(),
            timeout_ms,
            attestation: overrides.attestation.unwrap_or(settings.attestation),
            user_verification,
            exclude_credentials,
            resident_key: overrides.resident_key.unwrap_or(settings.resident_key),
            authenticator_attachment: overrides.authenticator_attachment,
        })
    }
}
