use laravel::model::Model;

use crate::keys::HostKey;
use crate::models::Passkey;
use crate::traits::PasskeyUser;

/// Who a sign-in must belong to: a model type, or one model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationExpectation {
    /// The owner's morph name.
    pub owner_type: String,
    /// The owner's key (`None`: any owner of the type).
    pub owner_key: Option<HostKey>,
}

impl AuthenticationExpectation {
    /// Any owner of the morph name `morph` (`user`, `admin`, …).
    pub fn owner_type(morph: impl Into<String>) -> Self {
        Self {
            owner_type: morph.into(),
            owner_key: None,
        }
    }

    /// Exactly `owner`.
    pub fn owner<M: Model<Key = HostKey>>(owner: &M) -> Self {
        Self {
            owner_type: M::META.morph.to_owned(),
            owner_key: Some(*M::META.key.get(owner)),
        }
    }

    /// Exactly `user`.
    pub fn for_user(user: &dyn PasskeyUser) -> Self {
        Self {
            owner_type: user.passkey_owner_type().to_owned(),
            owner_key: Some(user.passkey_owner_key()),
        }
    }

    /// Whether `passkey` belongs to the expected owner.
    pub fn matches(&self, passkey: &Passkey) -> bool {
        passkey.authenticatable_type == self.owner_type
            && self.owner_key.is_none_or(|key| key == passkey.authenticatable_id)
    }
}
