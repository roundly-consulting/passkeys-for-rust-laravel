//! The JSON a "your passkeys" endpoint returns (the PHP `PasskeyResource`): no credential id,
//! key, user handle or owner type.

use laravel::time::Timestamp;
use serde::Serialize;

use crate::models::Passkey;

/// One passkey as a client sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasskeyResource {
    /// The key.
    pub id: i64,
    /// The owner's name for it.
    pub name: Option<String>,
    /// The authenticator model's AAGUID.
    pub aaguid: Option<String>,
    /// The attestation type it was accepted at.
    pub attestation_type: Option<String>,
    /// The reported transports.
    pub transports: Option<Vec<String>>,
    /// Whether it may be backed up.
    pub backup_eligible: bool,
    /// Whether it is backed up.
    pub backup_state: bool,
    /// When it last signed in (`2026-10-03T09:30:15+00:00`).
    pub last_used_at: Option<String>,
    /// When it was registered.
    pub created_at: Option<String>,
}

impl From<&Passkey> for PasskeyResource {
    fn from(passkey: &Passkey) -> Self {
        Self {
            id: passkey.id,
            name: passkey.name.clone(),
            aaguid: passkey.aaguid.map(|aaguid| aaguid.to_string()),
            attestation_type: passkey.attestation_type.clone(),
            transports: passkey.transports.as_ref().map(|transports| transports.0.clone()),
            backup_eligible: passkey.backup_eligible,
            backup_state: passkey.backup_state,
            last_used_at: passkey.last_used_at.map(iso8601),
            created_at: passkey.created_at.map(iso8601),
        }
    }
}

impl From<Passkey> for PasskeyResource {
    fn from(passkey: Passkey) -> Self {
        Self::from(&passkey)
    }
}

impl PasskeyResource {
    /// Every passkey of a list, in order.
    pub fn collection<'a>(passkeys: impl IntoIterator<Item = &'a Passkey>) -> Vec<Self> {
        passkeys.into_iter().map(Self::from).collect()
    }
}

/// `2026-10-02T08:00:00+00:00`, Carbon's `toIso8601String()` in UTC.
fn iso8601(moment: Timestamp) -> String {
    moment.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}
