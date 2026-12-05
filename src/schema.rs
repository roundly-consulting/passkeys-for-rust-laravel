//! The host-table column passkeys need (the PHP `$table->passkeyUserHandle()` macro).

use laravel::db::schema::Blueprint;

use crate::config::PasskeysConfig;

/// Adds the user-handle column to a host table: nullable (the handle is minted on first use) and
/// unique (it resolves exactly one account in a discoverable sign-in), named after
/// `PASSKEYS_USER_HANDLE_COLUMN` (default `passkey_user_handle`).
///
/// ```ignore
/// tx.schema().alter("users", |table| {
///     passkeys_for_rust_laravel::schema::passkey_user_handle(table);
/// });
/// ```
pub fn passkey_user_handle(table: &mut Blueprint) {
    let column = if laravel::context::Context::current().is_some() {
        PasskeysConfig::current().user_handle_column
    } else {
        String::new()
    };
    let column = if column.trim().is_empty() {
        "passkey_user_handle".to_owned()
    } else {
        column
    };
    table.string(&column).nullable().unique();
}
