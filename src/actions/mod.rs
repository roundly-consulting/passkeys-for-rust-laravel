//! The package's use cases. The manager calls them; call them directly when you need one with
//! explicit settings (a test, a multi-tenant relying party).

mod generate_authentication_options;
mod generate_registration_options;
mod rename_passkey;
mod revoke_passkey;
mod verify_authentication;
mod verify_registration;

use std::sync::Arc;

pub use generate_authentication_options::GenerateAuthenticationOptions;
pub use generate_registration_options::GenerateRegistrationOptions;
pub use rename_passkey::RenamePasskey;
pub use revoke_passkey::RevokePasskey;
pub use verify_authentication::VerifyAuthentication;
pub use verify_registration::VerifyRegistration;

use crate::challenges::ChallengeStore;
use crate::data::ClientData;
use crate::error::{OriginProblem, PasskeysError, Result};
use crate::models::Passkey;

/// The challenge store bound in the container.
pub(crate) async fn challenge_store() -> Result<Arc<dyn ChallengeStore>> {
    Ok(Arc::from(
        package_toolkit_for_rust_laravel::app::resolve::<dyn ChallengeStore>().await?,
    ))
}

/// A ceremony id: 40 random letters and digits (PHP `Str::random(40)`).
pub(crate) fn ceremony_id() -> Result<String> {
    const ALPHABET: &[u8; 62] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    // Bytes at or above 248 (the largest multiple of 62) would favour the first characters.
    let mut id = String::with_capacity(40);
    while id.len() < 40 {
        let bytes =
            crypto_for_rust_laravel::random::bytes(64).map_err(|error| PasskeysError::Framework(error.into()))?;
        for byte in bytes.into_iter().filter(|byte| *byte < 248) {
            if id.len() == 40 {
                break;
            }
            id.push(char::from(ALPHABET[usize::from(byte % 62)]));
        }
    }
    Ok(id)
}

/// A base64url challenge of `bytes` random bytes (at least 16).
pub(crate) fn challenge(bytes: i64) -> Result<String> {
    let length = usize::try_from(bytes.max(16)).unwrap_or(16);
    let random =
        crypto_for_rust_laravel::random::bytes(length).map_err(|error| PasskeysError::Framework(error.into()))?;
    Ok(crypto_for_rust_laravel::codec::base64url::encode(random))
}

/// The descriptor of a stored passkey.
pub(crate) fn descriptor(passkey: &Passkey) -> Result<crate::data::CredentialDescriptor> {
    Ok(crate::data::CredentialDescriptor {
        id: passkey.raw_credential_id()?,
        transports: passkey.transport_list(),
    })
}

/// The origin must be configured; a cross-origin ceremony needs `PASSKEYS_ALLOW_CROSS_ORIGIN`.
pub(crate) fn assert_origin(client_data: &ClientData, origins: &[String], allow_cross_origin: bool) -> Result<()> {
    if !origins.contains(&client_data.origin) {
        return Err(OriginProblem::NotAllowed.into());
    }
    if client_data.cross_origin && !allow_cross_origin {
        return Err(OriginProblem::CrossOrigin.into());
    }
    Ok(())
}
