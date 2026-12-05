use crate::error::Result;
use crate::events::PasskeyRevoked;
use crate::models::Passkey;

/// Revokes (soft-deletes) a passkey and dispatches [`PasskeyRevoked`]. A revoked credential id
/// can't be registered again.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokePasskey;

impl RevokePasskey {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// Revokes `passkey`.
    ///
    /// # Errors
    ///
    /// A database or listener failure.
    pub async fn execute(&self, mut passkey: Passkey) -> Result<()> {
        passkey.trash().await?;
        PasskeyRevoked { passkey }.dispatch().await?;
        Ok(())
    }
}
