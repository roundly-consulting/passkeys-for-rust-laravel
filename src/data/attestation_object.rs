use crypto_for_rust_laravel::cose::CborValue;

use crate::error::{ClientDataProblem, Result};
use crate::support::cbor::{self, Entries};

/// A decoded attestation object: its format, its statement and the raw authenticator data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationObject {
    /// The statement format (`none`, `packed`, `apple`, …).
    pub format: String,
    /// The statement (`attStmt`): a map's entries, or an array's items under integer keys.
    pub statement: Entries,
    /// The raw authenticator data (`authData`).
    pub authenticator_data: Vec<u8>,
}

impl AttestationObject {
    /// Reads a decoded attestation object: string `fmt` (WebAuthn's format-identifier
    /// grammar, 1–32 printable ASCII characters without `"` or `\`) and `authData`, and an
    /// array `attStmt` (a missing or null one is empty).
    ///
    /// # Errors
    ///
    /// Anything else.
    pub fn from_decoded(decoded: CborValue) -> Result<Self> {
        let entries = cbor::entries(decoded).ok_or(ClientDataProblem::Malformed)?;
        let format = cbor::get(&entries, "fmt").and_then(cbor::string);
        let authenticator_data = cbor::get(&entries, "authData").and_then(cbor::string);
        let statement = match cbor::get(&entries, "attStmt") {
            None => Some(Vec::new()),
            Some(value) => cbor::entries(value.clone()),
        };
        let (Some(format), Some(authenticator_data), Some(statement)) = (format, authenticator_data, statement) else {
            return Err(ClientDataProblem::Malformed.into());
        };
        if !is_format_identifier(format) {
            return Err(ClientDataProblem::Malformed.into());
        }
        Ok(Self {
            format: String::from_utf8_lossy(format).into_owned(),
            statement,
            authenticator_data: authenticator_data.to_vec(),
        })
    }
}

/// `/\A[\x21\x23-\x5B\x5D-\x7E]{1,32}\z/`.
fn is_format_identifier(format: &[u8]) -> bool {
    (1..=32).contains(&format.len())
        && format
            .iter()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}
