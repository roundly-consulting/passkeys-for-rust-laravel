//! The WebAuthn user handle in the host table's column.

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::random;
use laravel::db::{self, Values, col};

use crate::config::PasskeySettings;
use crate::error::{PasskeysError, Result};
use crate::keys::HostKey;

/// The stored handle of the row `id`, minting and storing one when the column is empty.
pub(crate) async fn ensure(table: &str, key: &str, id: HostKey) -> Result<String> {
    let settings = PasskeySettings::current()?;
    let column = settings.user_handle_column.as_str();
    let row = || db::table(table).filter(col(key).eq(id));

    let existing: Option<Option<String>> = row().value(column).await?;
    if let Some(Some(handle)) = existing
        && !handle.is_empty()
    {
        return Ok(handle);
    }

    let bytes = usize::try_from(settings.user_handle_bytes).unwrap_or(32);
    let handle = base64url::encode(random::bytes(bytes).map_err(|error| PasskeysError::Framework(error.into()))?);
    // Fill only an empty column: a concurrent first call that got there first wins.
    let filled = row()
        .filter(col(column).is_null() | col(column).eq(""))
        .update(Values::new().set(column, handle.as_str()))
        .await?;
    if filled == 0 {
        let stored: Option<Option<String>> = row().value(column).await?;
        if let Some(Some(stored)) = stored
            && !stored.is_empty()
        {
            return Ok(stored);
        }
    }
    Ok(handle)
}

/// The stored handle of the live row `id` (`None`: no such row).
pub(crate) async fn stored(table: &str, key: &str, deleted_at: Option<&str>, id: HostKey) -> Result<Option<String>> {
    let settings = PasskeySettings::current()?;
    let query = db::table(table).filter(col(key).eq(id));
    let query = match deleted_at {
        Some(deleted_at) => query.filter(col(deleted_at).is_null()),
        None => query,
    };
    let exists = query.clone().exists().await?;
    if !exists {
        return Ok(None);
    }
    let handle: Option<Option<String>> = query.value(settings.user_handle_column.as_str()).await?;
    Ok(Some(handle.flatten().unwrap_or_default()))
}
