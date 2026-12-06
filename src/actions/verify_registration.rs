use std::sync::Arc;

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::cose::AuthenticatorData;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm, constant_time_equals};
use laravel::db::Json;
use laravel::model::create;
use laravel::str::Uuid;

use super::{assert_origin, challenge_store};
use crate::attestation::{AttestationFormats, AttestationGate, AttestationResult};
use crate::challenges::ChallengeStore;
use crate::config::PasskeySettings;
use crate::data::{ChallengeData, ClientData, RegistrationResponse};
use crate::enums::{CeremonyType, UserVerification};
use crate::error::{
    AlgorithmProblem, AuthenticatorDataProblem, ChallengeProblem, ClientDataProblem, PasskeysError, Result,
};
use crate::events::PasskeyRegistered;
use crate::models::Passkey;
use crate::support::{aaguid, credential_crypto};
use crate::traits::PasskeyUser;

/// WebAuthn caps credential ids at 1023 bytes.
const MAX_CREDENTIAL_ID_BYTES: usize = 1023;

/// Finishes a registration (WebAuthn §7.1): checks the client data, takes the ceremony's
/// challenge (single use), checks origin, relying party, flags and algorithm, runs the
/// attestation through the trust ladder, refuses a credential id already registered (revoked
/// ones included), stores the passkey and dispatches [`PasskeyRegistered`].
#[derive(Clone)]
pub struct VerifyRegistration {
    settings: PasskeySettings,
    challenges: Arc<dyn ChallengeStore>,
    gate: AttestationGate,
}

impl VerifyRegistration {
    /// The action under `settings`, with `challenges` and the attestation `formats`.
    pub fn new(
        settings: PasskeySettings,
        challenges: Arc<dyn ChallengeStore>,
        formats: Arc<AttestationFormats>,
    ) -> Self {
        Self {
            gate: AttestationGate::new(formats, settings.clone()),
            settings,
            challenges,
        }
    }

    /// The action of the running application.
    ///
    /// # Errors
    ///
    /// Invalid settings, or no challenge store or format registry bound.
    pub async fn from_container() -> Result<Self> {
        let formats = Arc::from(package_toolkit_for_rust_laravel::app::resolve::<AttestationFormats>().await?);
        Ok(Self::new(
            PasskeySettings::current()?,
            challenge_store().await?,
            formats,
        ))
    }

    /// Verifies `response` for `user` and stores the passkey under `name`.
    ///
    /// # Errors
    ///
    /// The first check that fails, with the PHP twin's verdict.
    pub async fn execute(
        &self,
        user: &dyn PasskeyUser,
        response: &RegistrationResponse,
        name: Option<&str>,
    ) -> Result<Passkey> {
        let settings = &self.settings;
        let rp_id = settings.require_rp_id()?;
        let origins = settings.require_origins()?;

        let client_data = ClientData::from_json(&response.client_data_json)?;
        if client_data.type_ != "webauthn.create" {
            return Err(ClientDataProblem::WrongType("webauthn.create".to_owned()).into());
        }
        let challenge = self.pull_challenge(response.ceremony_id.as_deref()).await?;
        if challenge.type_ != CeremonyType::Registration {
            return Err(ChallengeProblem::CeremonyType.into());
        }
        if !constant_time_equals(challenge.challenge.as_bytes(), client_data.challenge.as_bytes()) {
            return Err(ChallengeProblem::Challenge.into());
        }
        if let Some(bound) = &challenge.user_handle
            && !constant_time_equals(bound.as_bytes(), user.passkey_user_handle().await?.as_bytes())
        {
            return Err(ChallengeProblem::UserHandle.into());
        }
        assert_origin(&client_data, origins, settings.allow_cross_origin)?;

        let digest = Digest::new(HashAlgorithm::Sha256);
        let client_data_hash = digest.raw(&response.client_data_json);
        let attestation = credential_crypto::attestation_object(&response.attestation_object)?;
        let parsed = credential_crypto::authenticator_data(&attestation.authenticator_data)?;
        if !constant_time_equals(digest.raw(rp_id), parsed.rp_id_hash) {
            return Err(PasskeysError::RpIdMismatch);
        }
        assert_flags(&parsed, challenge.user_verification)?;
        let (Some(cose_key), Some(credential_id), Some(cose_key_bytes)) =
            (&parsed.cose_key, &parsed.credential_id, &parsed.cose_key_bytes)
        else {
            return Err(AuthenticatorDataProblem::AttestedDataMissing.into());
        };
        if credential_id.len() > MAX_CREDENTIAL_ID_BYTES {
            return Err(AuthenticatorDataProblem::CredentialIdTooLong.into());
        }
        let algorithm = credential_crypto::cose_algorithm(cose_key)?.id();
        if !settings.algorithms.contains(&algorithm) {
            return Err(AlgorithmProblem::Id(algorithm).into());
        }

        let result = self.gate.verify(&attestation, &parsed, &client_data_hash).await?;

        let credential_id = base64url::encode(credential_id);
        if Passkey::query()
            .filter(Passkey::for_credential_id(&credential_id))
            .exists()
            .await?
        {
            return Err(PasskeysError::CredentialAlreadyRegistered);
        }
        let passkey = persist(
            user,
            response,
            &parsed,
            Stored {
                credential_id,
                cose_key_bytes,
                user_handle: user.passkey_user_handle().await?,
            },
            &result,
            name,
        )
        .await?;

        PasskeyRegistered {
            passkey: passkey.clone(),
        }
        .dispatch()
        .await?;
        Ok(passkey)
    }

    async fn pull_challenge(&self, ceremony_id: Option<&str>) -> Result<ChallengeData> {
        let Some(ceremony_id) = ceremony_id else {
            return Err(PasskeysError::ChallengeExpired);
        };
        self.challenges
            .pull(ceremony_id)
            .await?
            .ok_or(PasskeysError::ChallengeExpired)
    }
}

/// UP must be set, UV when required, and BS only with BE.
pub(crate) fn assert_flags(parsed: &AuthenticatorData, user_verification: UserVerification) -> Result<()> {
    if !parsed.flags.user_present {
        return Err(AuthenticatorDataProblem::UserPresenceMissing.into());
    }
    if user_verification == UserVerification::Required && !parsed.flags.user_verified {
        return Err(PasskeysError::UserVerificationRequired);
    }
    if parsed.flags.backup_state && !parsed.flags.backup_eligible {
        return Err(AuthenticatorDataProblem::BackupStateInconsistent.into());
    }
    Ok(())
}

struct Stored<'a> {
    credential_id: String,
    cose_key_bytes: &'a [u8],
    user_handle: String,
}

async fn persist(
    user: &dyn PasskeyUser,
    response: &RegistrationResponse,
    parsed: &AuthenticatorData,
    stored: Stored<'_>,
    result: &AttestationResult,
    name: Option<&str>,
) -> Result<Passkey> {
    let aaguid = aaguid::format(parsed.aaguid.as_ref().map(<[u8; 16]>::as_slice))
        .and_then(|aaguid| Uuid::parse_str(&aaguid).ok());
    let created = create!(Passkey {
        authenticatable_type: user.passkey_owner_type().to_owned(),
        authenticatable_id: user.passkey_owner_key(),
        credential_id_hash: Passkey::hash_credential_id(&stored.credential_id),
        credential_id: stored.credential_id,
        public_key: credential_crypto::encode_public_key(stored.cose_key_bytes),
        user_handle: stored.user_handle,
        transports: Some(Json(response.transports.clone())),
        aaguid: aaguid,
        sign_count: i64::from(parsed.sign_count),
        name: name.map(str::to_owned),
        attestation_format: Some(result.format.clone()),
        attestation_type: Some(result.type_.as_str().to_owned()),
        backup_eligible: parsed.flags.backup_eligible,
        backup_state: parsed.flags.backup_state,
    })
    .await;
    match created {
        Ok(passkey) => Ok(passkey),
        // A concurrent registration of the same credential won the unique index.
        Err(error) if laravel::db::is_unique_violation(&error) => Err(PasskeysError::CredentialAlreadyRegistered),
        Err(error) => Err(error.into()),
    }
}
