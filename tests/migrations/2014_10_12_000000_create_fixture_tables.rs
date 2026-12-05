//! Host fixture tables: users and API clients, two passkey owner types with their user-handle
//! columns.

use laravel::db::AnyTransaction;
use passkeys_for_rust_laravel::schema;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name").nullable();
            table.string("email").nullable();
            schema::passkey_user_handle(table);
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("clients", |table| {
            table.id();
            table.string("name").nullable();
            table.string("email").nullable();
            schema::passkey_user_handle(table);
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("members", |table| {
            table.id();
            table.string("name").nullable();
            table.string("email").nullable();
            schema::passkey_user_handle(table);
            table.timestamps();
            table.soft_deletes();
        })
        .await
}
