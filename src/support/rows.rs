//! The read roots every action shares: live rows only, as the PHP twin's `SoftDeletes` scope adds
//! `deleted_at IS NULL` to every query it builds.

use laravel::db::Builder;

use crate::models::Passkey;
use crate::traits::PasskeyUser;

/// Every live (not revoked) row.
pub(crate) fn passkeys() -> Builder<Passkey> {
    Passkey::query().filter(Passkey::not_trashed())
}

/// The live row with key `id`.
pub(crate) fn by_id(id: i64) -> Builder<Passkey> {
    passkeys().filter(Passkey::id.eq(id))
}

/// The live rows of `user` (its morph name AND its key: ids collide across owner tables), in
/// key order.
pub(crate) fn owned(user: &dyn PasskeyUser) -> Builder<Passkey> {
    passkeys()
        .filter(Passkey::owned_by(user.passkey_owner_type(), user.passkey_owner_key()))
        .order_by(Passkey::id.asc())
}
