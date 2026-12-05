use std::sync::Arc;

use super::{ceremony_id, challenge, challenge_store, descriptor};
use crate::challenges::ChallengeStore;
use crate::config::PasskeySettings;
use crate::data::{AuthenticationOptionsOverrides, ChallengeData, RequestOptions};
use crate::enums::CeremonyType;
use crate::error::Result;
use crate::support::rows;
use crate::traits::PasskeyUser;

/// Starts a sign-in: stores a challenge and returns the options for
/// `navigator.credentials.get()`. Bound to a user, the challenge accepts only that user's
/// passkeys (listed in `allowCredentials`); without one, any discoverable passkey that returns
/// its user handle.
#[derive(Clone)]
pub struct GenerateAuthenticationOptions {
    settings: PasskeySettings,
    challenges: Arc<dyn ChallengeStore>,
}

impl GenerateAuthenticationOptions {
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
        user: Option<&dyn PasskeyUser>,
        overrides: AuthenticationOptionsOverrides,
    ) -> Result<RequestOptions> {
        let settings = &self.settings;
        let rp_id = settings.require_rp_id()?.to_owned();
        settings.require_origins()?;
        let user_verification = overrides.user_verification.unwrap_or(settings.user_verification);
        let timeout_ms = overrides.timeout_ms.unwrap_or(settings.timeout_ms);
        let passkeys = match user {
            Some(user) => rows::owned(user).get().await?,
            None => Vec::new(),
        };
        let ceremony_id = ceremony_id()?;
        let challenge = challenge(settings.challenge_bytes)?;
        let user_handle = match user {
            Some(user) => Some(user.passkey_user_handle().await?),
            None => None,
        };

        self.challenges
            .put(
                &ceremony_id,
                &ChallengeData {
                    challenge: challenge.clone(),
                    user_verification,
                    algorithms: settings.algorithms.clone(),
                    type_: CeremonyType::Authentication,
                    user_handle,
                    allowed_credential_hashes: passkeys
                        .iter()
                        .map(|passkey| passkey.credential_id_hash.clone())
                        .collect(),
                },
                settings.challenge_ttl_for(timeout_ms),
            )
            .await?;

        Ok(RequestOptions {
            ceremony_id,
            rp_id,
            challenge,
            timeout_ms,
            user_verification,
            allow_credentials: passkeys.iter().map(descriptor).collect::<Result<Vec<_>>>()?,
        })
    }
}
