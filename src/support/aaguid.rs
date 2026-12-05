//! The authenticator's AAGUID as a UUID string (the PHP `Aaguid::format`).

use crypto_for_rust_laravel::codec::hex;

/// The AAGUID in its canonical lower-case 8-4-4-4-12 form, or `None` when there is none: absent,
/// not 16 bytes, or all zeros ("no model disclosed").
pub fn format(raw: Option<&[u8]>) -> Option<String> {
    let raw = raw?;
    if raw.len() != 16 || raw.iter().all(|byte| *byte == 0) {
        return None;
    }
    let hex = hex::encode(raw);
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}
