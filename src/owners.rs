//! The owner types the host registered (`PasskeysServiceProvider::new().owner::<User>()`).
//!
//! PHP resolves a passkey's owner through `morphTo`, so a sign-in can tell a live owner from a
//! deleted one, and compares the owner's stored handle with the passkey's. Laravel Rust has no
//! global morph map, so the provider records, per morph name, how to read an owner's stored
//! handle. A passkey of an unregistered owner type can't sign in.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crypto_for_rust_laravel::hash::constant_time_equals;

use crate::error::Result;
use crate::keys::HostKey;
use crate::models::Passkey;
use crate::traits::HasPasskeys;

type HandleFuture = Pin<Box<dyn Future<Output = Result<Option<String>>> + Send>>;
type Handle = Arc<dyn Fn(HostKey) -> HandleFuture + Send + Sync>;

/// The registered owner types.
#[derive(Clone, Default)]
pub struct PasskeyOwners {
    entries: HashMap<&'static str, Handle>,
}

impl fmt::Debug for PasskeyOwners {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut kinds: Vec<&&str> = self.entries.keys().collect();
        kinds.sort();
        formatter.debug_struct("PasskeyOwners").field("kinds", &kinds).finish()
    }
}

impl PasskeyOwners {
    /// Registers `U` under its morph name.
    pub fn register<U: HasPasskeys>(&mut self) {
        self.entries
            .insert(U::META.morph, Arc::new(|id| Box::pin(U::passkey_owner_handle(id))));
    }

    /// Whether `kind` is registered.
    pub fn contains(&self, kind: &str) -> bool {
        self.entries.contains_key(kind)
    }

    /// Whether the passkey's owner still exists and still holds the handle the passkey was
    /// registered under (compared in constant time).
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn holds(&self, passkey: &Passkey) -> Result<bool> {
        let Some(handle) = self.entries.get(passkey.authenticatable_type.as_str()) else {
            return Ok(false);
        };
        Ok(handle(passkey.authenticatable_id)
            .await?
            .is_some_and(|stored| constant_time_equals(stored.as_bytes(), passkey.user_handle.as_bytes())))
    }
}

/// The registry of the running application.
pub(crate) async fn owners() -> Result<Arc<PasskeyOwners>> {
    Ok(Arc::from(
        package_toolkit_for_rust_laravel::app::resolve::<PasskeyOwners>().await?,
    ))
}
