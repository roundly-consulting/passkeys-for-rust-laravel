//! The attestation type a registration was accepted at (`none`, `self`, `basic`, `attca`,
//! `anonca`). Purely additive: rows registered before it stay null.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("passkeys", |table| {
            table
                .string("attestation_type")
                .length(16)
                .nullable()
                .after("attestation_format");
        })
        .await
}
