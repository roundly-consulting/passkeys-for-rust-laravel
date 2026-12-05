//! Internal building blocks: the crypto boundary, CBOR lookups, PHP value rules and the rows the
//! manager reads.

pub mod aaguid;
pub(crate) mod cbor;
pub(crate) mod credential_crypto;
pub(crate) mod php;
pub(crate) mod rows;
pub(crate) mod user_handle;
