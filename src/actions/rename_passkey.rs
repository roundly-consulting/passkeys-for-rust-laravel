use laravel::model::update;

use crate::error::Result;
use crate::events::PasskeyRenamed;
use crate::models::Passkey;

/// Renames a passkey and dispatches [`PasskeyRenamed`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RenamePasskey;

impl RenamePasskey {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// Renames `passkey` to `name`.
    ///
    /// # Errors
    ///
    /// A database or listener failure.
    pub async fn execute(&self, mut passkey: Passkey, name: &str) -> Result<Passkey> {
        let previous_name = passkey.name.clone();
        update!(passkey {
            name: Some(name.to_owned())
        })
        .await?;
        PasskeyRenamed {
            passkey: passkey.clone(),
            previous_name,
        }
        .dispatch()
        .await?;
        Ok(passkey)
    }
}
