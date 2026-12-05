//! Where ceremony challenges live between the options and the response (the PHP
//! `ChallengeRepository`): single-use, bound to the ceremony id, gone after their lifetime.

use std::time::Duration;

use laravel::cache::Repository;
use package_toolkit_for_rust_laravel::async_trait;

use crate::data::ChallengeData;
use crate::error::Result;

/// Keeps one challenge per ceremony id. A host may bind its own (`Arc<dyn ChallengeStore>`) in
/// the container.
#[async_trait]
pub trait ChallengeStore: Send + Sync {
    /// Stores `challenge` under `ceremony_id` for `ttl_seconds`.
    async fn put(&self, ceremony_id: &str, challenge: &ChallengeData, ttl_seconds: i64) -> Result<()>;

    /// Takes the challenge of `ceremony_id` out of the store: a second pull of the same id finds
    /// nothing. `None` when it expired, was used, or never existed.
    async fn pull(&self, ceremony_id: &str) -> Result<Option<ChallengeData>>;
}

/// The cache-backed store: `passkeys:challenge:<ceremony id>` in the configured cache store
/// (`PASSKEYS_CHALLENGE_STORE`, or the default one). A pull holds a 10-second lock on the id, so
/// two concurrent responses to one ceremony can't both take its challenge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheChallengeStore {
    store: Option<String>,
}

const PREFIX: &str = "passkeys:challenge:";
const LOCK_PREFIX: &str = "passkeys:challenge-lock:";
const LOCK_SECONDS: u64 = 10;

impl CacheChallengeStore {
    /// A store in the cache store `store` (`None`: the default store).
    pub fn new(store: Option<String>) -> Self {
        Self { store }
    }

    fn repository(&self) -> Result<Repository> {
        Ok(match &self.store {
            Some(name) => laravel::cache::store(name)?,
            None => laravel::cache::manager().default_store()?,
        })
    }
}

#[async_trait]
impl ChallengeStore for CacheChallengeStore {
    async fn put(&self, ceremony_id: &str, challenge: &ChallengeData, ttl_seconds: i64) -> Result<()> {
        let ttl = Duration::from_secs(u64::try_from(ttl_seconds.max(1)).unwrap_or(1));
        self.repository()?
            .put(&format!("{PREFIX}{ceremony_id}"), challenge.to_value(), ttl)
            .await?;
        Ok(())
    }

    async fn pull(&self, ceremony_id: &str) -> Result<Option<ChallengeData>> {
        let repository = self.repository()?;
        let key = format!("{PREFIX}{ceremony_id}");
        let pulled = repository
            .lock(
                &format!("{LOCK_PREFIX}{ceremony_id}"),
                Duration::from_secs(LOCK_SECONDS),
            )
            .get(async || repository.pull::<serde_json::Value>(&key).await)
            .await?;
        Ok(pulled.flatten().as_ref().and_then(ChallengeData::from_value))
    }
}
