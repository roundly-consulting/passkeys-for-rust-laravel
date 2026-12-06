//! The `passkeys` table: one row per registered credential.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            // `PASSKEYS_KEY_TYPE`: the crate's `uuid-keys` / `ulid-keys` feature picks the columns.
            #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
            table.morphs("authenticatable");
            #[cfg(feature = "uuid-keys")]
            table.uuid_morphs("authenticatable");
            #[cfg(feature = "ulid-keys")]
            table.ulid_morphs("authenticatable");
            // A roaming security key's credential id can reach ~1364 base64url characters (up to
            // 1023 raw bytes), past a varchar(255): it is text, and the unique index sits on its
            // fixed-length SHA-256.
            table.text("credential_id");
            table.char("credential_id_hash").length(64).unique();
            table.text("public_key");
            table.string("user_handle").index();
            table.jsonb("transports").nullable();
            table.uuid("aaguid").nullable();
            table.big_integer("sign_count").unsigned().default("0");
            table.string("name").nullable();
            table.string("attestation_format").nullable();
            table.boolean("backup_eligible").default("0");
            table.boolean("backup_state").default("0");
            table.timestamp("last_used_at").nullable();
            table.timestamps();
            table.soft_deletes();
        })
        .await
}
