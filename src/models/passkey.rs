use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use laravel::db::{Condition, Json};
use laravel::model::{Faker, IntoCreate, create, factory, model, update};
use laravel::str::Uuid;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::error::{PasskeysError, Result};
use crate::keys::{self, HostKey};

/// The transports an authenticator reported (`usb`, `nfc`, `ble`, `internal`, `hybrid`, …).
pub type Transports = Json<Vec<String>>;

/// A registered passkey (`passkeys`): one WebAuthn credential of one owner.
///
/// `Passkey::query()` sees every row, revoked (soft-deleted) ones included; the package reads
/// only live rows ([`Passkey::not_trashed`]), as the PHP twin's `SoftDeletes` scope does. The
/// credential id, its hash, the public key and the user handle never serialize, so a "your
/// passkeys" endpoint can't leak them.
#[model(table = "passkeys", morph = "passkey")]
pub struct Passkey {
    /// The key.
    pub id: i64,
    /// The owner's morph name.
    pub authenticatable_type: String,
    /// The owner's key: an integer, or a UUID / ULID with the `uuid-keys` / `ulid-keys` feature.
    pub authenticatable_id: HostKey,
    /// The credential id, unpadded base64url.
    #[serde(skip)]
    pub credential_id: String,
    /// The lower-case hex SHA-256 of `credential_id` (the unique lookup key).
    #[serde(skip)]
    pub credential_id_hash: String,
    /// The credential's COSE public key, padded base64.
    #[serde(skip)]
    pub public_key: String,
    /// The owner's WebAuthn user handle when the credential was registered.
    #[serde(skip)]
    pub user_handle: String,
    /// The transports the authenticator reported.
    pub transports: Option<Transports>,
    /// The authenticator model's AAGUID (`None`: undisclosed).
    pub aaguid: Option<Uuid>,
    /// The last signature counter seen.
    pub sign_count: i64,
    /// The owner's name for it.
    pub name: Option<String>,
    /// The attestation statement format registered with.
    pub attestation_format: Option<String>,
    /// The attestation type it was accepted at (`none`, `self`, `basic`, `anonca`, …).
    pub attestation_type: Option<String>,
    /// Whether the credential may be backed up (synced); fixed at registration.
    pub backup_eligible: bool,
    /// Whether it is backed up, as last reported.
    pub backup_state: bool,
    /// When it last signed in.
    pub last_used_at: Option<Timestamp>,
    /// When it was registered.
    pub created_at: Option<Timestamp>,
    /// When it last changed.
    pub updated_at: Option<Timestamp>,
    /// When it was revoked.
    pub deleted_at: Option<Timestamp>,
}

impl Passkey {
    /// The lookup hash of a base64url credential id: lower-case hex SHA-256.
    pub fn hash_credential_id(credential_id: &str) -> String {
        Digest::new(HashAlgorithm::Sha256).hex(credential_id)
    }

    /// Live rows (the PHP `SoftDeletes` scope).
    pub fn not_trashed() -> Condition {
        Passkey::deleted_at.is_null()
    }

    /// Revoked rows only.
    pub fn only_trashed() -> Condition {
        Passkey::deleted_at.is_not_null()
    }

    /// The row of a base64url credential id, by its hash.
    pub fn for_credential_id(credential_id: &str) -> Condition {
        Passkey::credential_id_hash.eq(Self::hash_credential_id(credential_id))
    }

    /// Rows of one WebAuthn user handle.
    pub fn for_user_handle(user_handle: &str) -> Condition {
        Passkey::user_handle.eq(user_handle.to_owned())
    }

    /// Rows of exactly this owner: its morph name AND its key.
    pub fn owned_by(owner_type: &str, owner_id: HostKey) -> Condition {
        Passkey::authenticatable_type.eq(owner_type.to_owned()) & Passkey::authenticatable_id.eq(owner_id)
    }

    /// The owner, by morph name and key.
    pub fn owner(&self) -> ModelRef {
        ModelRef::new(
            self.authenticatable_type.clone(),
            keys::to_ref(&self.authenticatable_id),
        )
    }

    /// The reported transports (empty when none).
    pub fn transport_list(&self) -> Vec<String> {
        self.transports
            .as_ref()
            .map_or_default(|transports| transports.0.clone())
    }

    /// The raw credential id.
    ///
    /// # Errors
    ///
    /// When the stored id isn't base64url.
    pub fn raw_credential_id(&self) -> Result<Vec<u8>> {
        base64url::decode(&self.credential_id).map_err(|_| crate::error::ClientDataProblem::Malformed.into())
    }

    /// Whether the passkey is revoked.
    pub fn trashed(&self) -> bool {
        self.deleted_at.is_some()
    }

    /// Advances the stored counter to `sign_count` in one conditional UPDATE, recording the use:
    /// only when it moves forward (or stays 0 for a counterless authenticator), so two
    /// concurrent sign-ins can't both win with the same counter. Revoked rows never advance.
    ///
    /// `false` when it didn't advance; `self` is then re-read.
    ///
    /// # Errors
    ///
    /// A database failure, or [`PasskeysError::CredentialNotFound`] when the row no longer exists.
    pub async fn advance_sign_count(&mut self, sign_count: i64, backup_state: bool) -> Result<bool> {
        let now = laravel::now().timestamp();
        let counter = if sign_count == 0 {
            Passkey::sign_count.eq(0_i64)
        } else {
            Passkey::sign_count.lt(sign_count)
        };
        let updated = Passkey::query()
            .filter(Passkey::id.eq(self.id))
            .filter(Self::not_trashed())
            .filter(counter)
            .update()
            .sign_count(sign_count)
            .backup_state(backup_state)
            .last_used_at(Some(now))
            .updated_at(Some(now))
            .await?;
        if updated != 1 {
            // PHP's `refresh()` throws on a missing row: a passkey deleted mid-ceremony is gone,
            // never a counter regression that still signs in.
            *self = Passkey::query()
                .filter(Passkey::id.eq(self.id))
                .first()
                .await?
                .ok_or(PasskeysError::CredentialNotFound)?;
            return Ok(false);
        }
        self.sign_count = sign_count;
        self.backup_state = backup_state;
        self.last_used_at = Some(now);
        self.updated_at = Some(now);
        Ok(true)
    }

    /// Records a sign-in without touching the counter.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn record_usage(&mut self, backup_state: bool) -> Result<()> {
        let now = laravel::now().timestamp();
        Passkey::query()
            .filter(Passkey::id.eq(self.id))
            .filter(Self::not_trashed())
            .update()
            .backup_state(backup_state)
            .last_used_at(Some(now))
            .updated_at(Some(now))
            .await?;
        self.backup_state = backup_state;
        self.last_used_at = Some(now);
        self.updated_at = Some(now);
        Ok(())
    }

    /// Revokes the passkey (soft delete).
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn trash(&mut self) -> Result<()> {
        let now = laravel::now().timestamp();
        update!(self { deleted_at: Some(now) }).await?;
        Ok(())
    }

    /// Restores a revoked passkey.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn restore(&mut self) -> Result<()> {
        update!(self {
            deleted_at: None::<Timestamp>
        })
        .await?;
        Ok(())
    }
}

/// An ES256 test credential's COSE key (padded base64), as the PHP twin's factory stores.
const ES256_COSE_KEY: &str =
    "pQECAyYgASFYIIQMDyY3s9K6LZYHzqSMVK7PQluvNG5h6hYFuN42SrulIlggvLM+FoEu5f7dYBCl7UhdPgBpjhqlxXHpMmDdgwN7bPA=";

/// An RS256 test credential's COSE key (padded base64).
const RS256_COSE_KEY: &str = "pAEDAzkBACBZAQCTcTiHTnHVnNUVCXOhtDSv3JONslJXb8czvlgOYWWdQOn3pfo+qqTpKJT++sWya0VDIf8rVJwwdasamiVW5wdu9tH7WkCajw2OU7/MPzavYLWbn48ynUX9v2tT/sO7JwGPOe9KNX+xDVPwHs+gfOhBPE1/LdHQ0p20QE1BN5Nptwn+UQjXIKRK2iT9R/volrkj7OH3QzRHMvpEKzJbyRR1y+NvTRQ6E5SBKRbwX2E/alCPBe+B0/FxaPivBRcSOcKxDPdXBzz42HrZHvE1AaYKu3E2anMAIU8iWO2r05o19YLe19KJokxOh+RftYRrHHjHg8miCDNJf0DvNEp0afVZIUMBAAE=";

/// Builds passkeys: a placeholder `user` owner, a random credential id and user handle, an ES256
/// key, two transports, a random AAGUID, synced flags and a use now.
#[factory(Passkey)]
pub struct PasskeyFactory;

impl PasskeyFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Passkey> {
        let credential_id = base64url::encode(laravel::str::random(32));
        create!(Passkey {
            authenticatable_type: "user",
            authenticatable_id: keys::fake(fake),
            credential_id_hash: Passkey::hash_credential_id(&credential_id),
            credential_id: credential_id,
            public_key: ES256_COSE_KEY,
            user_handle: base64url::encode(laravel::str::random(32)),
            transports: Some(Json(vec!["internal".to_owned(), "hybrid".to_owned()])),
            aaguid: Some(fake.uuid()),
            sign_count: fake.number(0_i64..=50),
            attestation_format: Some("none".to_owned()),
            backup_eligible: true,
            backup_state: true,
            last_used_at: Some(laravel::now().timestamp()),
        })
    }

    /// An ES256 credential key.
    #[must_use]
    pub fn es256(self) -> Self {
        self.state(|passkey, _| {
            passkey
                .public_key(ES256_COSE_KEY)
                .attestation_format(Some("none".to_owned()))
        })
    }

    /// An RS256 credential key.
    #[must_use]
    pub fn rs256(self) -> Self {
        self.state(|passkey, _| {
            passkey
                .public_key(RS256_COSE_KEY)
                .attestation_format(Some("none".to_owned()))
        })
    }

    /// The base64url credential id `credential_id` (and its hash).
    #[must_use]
    pub fn with_credential_id(self, credential_id: impl Into<String>) -> Self {
        let credential_id = credential_id.into();
        self.state(move |passkey, _| {
            passkey
                .credential_id_hash(Passkey::hash_credential_id(&credential_id))
                .credential_id(credential_id.clone())
        })
    }

    /// Owned by `owner`, registered under `user_handle`.
    ///
    /// # Panics
    ///
    /// When the reference's key isn't one this build stores ([`HostKey`]).
    #[must_use]
    pub fn for_owner(self, owner: &ModelRef, user_handle: impl Into<String>) -> Self {
        let (kind, id) = owner_parts(owner);
        let user_handle = user_handle.into();
        self.state(move |passkey, _| {
            passkey
                .authenticatable_type(kind.clone())
                .authenticatable_id(id)
                .user_handle(user_handle.clone())
        })
    }

    /// Never used: counter 0, no last use.
    #[must_use]
    pub fn never_used(self) -> Self {
        self.state(|passkey, _| passkey.sign_count(0_i64).last_used_at(None::<Timestamp>))
    }
}

// A factory is test tooling: a string key here is a mistake in the test, not host input.
#[allow(clippy::panic)]
fn owner_parts(owner: &ModelRef) -> (String, HostKey) {
    let Some(id) = keys::parse(&owner.id) else {
        panic!(
            "the passkeys.authenticatable_id column holds {} keys; [{}] has the key [{}]",
            keys::described(),
            owner.kind,
            owner.id
        );
    };
    (owner.kind.clone(), id)
}
