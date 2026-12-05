//! The service provider: config, translations, the API, the challenge store, the attestation
//! formats, the owner registry and the migrations.

use std::fmt;
use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::embed::Embedded;
use laravel::foundation::ServiceProvider;
use package_toolkit_for_rust_laravel::translation;

use crate::NAMESPACE;
use crate::attestation::{AttestationFormat, AttestationFormats};
use crate::challenges::{CacheChallengeStore, ChallengeStore};
use crate::config::PasskeysConfig;
use crate::contract::PasskeysApi;
use crate::manager::PasskeysManager;
use crate::owners::PasskeyOwners;
use crate::traits::HasPasskeys;

static LANG: Embedded = laravel::embed!("resources/lang");

laravel::db::migrations!(fn migrations = "database/migrations");

type OwnerRegistration = Arc<dyn Fn(&mut PasskeyOwners) + Send + Sync>;
type FormatRegistration = Arc<dyn Fn(&mut AttestationFormats) + Send + Sync>;

/// Registers the package. Name every model that owns passkeys:
///
/// ```ignore
/// providers.add(PasskeysServiceProvider::new().owner::<User>());
/// ```
#[derive(Clone, Default)]
pub struct PasskeysServiceProvider {
    owners: Vec<OwnerRegistration>,
    formats: Vec<FormatRegistration>,
}

impl fmt::Debug for PasskeysServiceProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeysServiceProvider")
            .field("owners", &self.owners.len())
            .field("formats", &self.formats.len())
            .finish()
    }
}

impl PasskeysServiceProvider {
    /// A provider without owner types.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `U` as a passkey owner: its passkeys can sign in.
    #[must_use]
    pub fn owner<U: HasPasskeys>(mut self) -> Self {
        self.owners.push(Arc::new(PasskeyOwners::register::<U>));
        self
    }

    /// Registers (or replaces) the verifier of an attestation `format` (`tpm`, `android-key`, …).
    #[must_use]
    pub fn attestation_format<F: AttestationFormat + Clone + 'static>(mut self, format: &str, verifier: F) -> Self {
        let format = format.to_owned();
        self.formats.push(Arc::new(move |formats: &mut AttestationFormats| {
            formats.register(format.clone(), verifier.clone());
        }));
        self
    }
}

impl ServiceProvider for PasskeysServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        translation::register(NAMESPACE, &LANG);
        app.instance_as(Arc::new(PasskeysManager) as Arc<dyn PasskeysApi>);

        let store = app.config().section::<PasskeysConfig>().challenge_store.clone();
        let store = store.filter(|store| !store.trim().is_empty());
        app.instance_as(Arc::new(CacheChallengeStore::new(store)) as Arc<dyn ChallengeStore>);

        let mut formats = AttestationFormats::default();
        for registration in &self.formats {
            registration(&mut formats);
        }
        app.instance(formats);

        let mut owners = PasskeyOwners::default();
        for registration in &self.owners {
            registration(&mut owners);
        }
        app.instance(owners);

        if app.config().section::<PasskeysConfig>().run_migrations {
            app.migrations().add(migrations());
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<PasskeysConfig>().clone();
        let url = app.config().app.url.clone();
        let name = app.config().app.name.clone();
        config.settings_for(Some(&url), Some(&name))?;
        app.resolve::<PasskeyOwners>().await?;
        Ok(())
    }
}
