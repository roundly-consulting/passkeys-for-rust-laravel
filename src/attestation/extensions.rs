use crypto_for_rust_laravel::asn1::{DerDecoder, DerElement, DerInteger, TagClass};
use crypto_for_rust_laravel::x509::Certificate;

/// Reads the X.509 extensions attestation depends on (basicConstraints, keyUsage, the FIDO
/// AAGUID and Apple's nonce), the way the PHP twin's `CertificateExtensions` does.
#[derive(Debug, Clone, Copy, Default)]
pub struct CertificateExtensions;

/// `basicConstraints`.
pub const BASIC_CONSTRAINTS_OID: &str = "2.5.29.19";
/// `keyUsage`.
pub const KEY_USAGE_OID: &str = "2.5.29.15";
/// `id-fido-gen-ce-aaguid`.
pub const FIDO_AAGUID_OID: &str = "1.3.6.1.4.1.45724.1.1.4";
/// Apple's anonymous-attestation nonce.
pub const APPLE_NONCE_OID: &str = "1.2.840.113635.100.8.2";

/// A malformed extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl CertificateExtensions {
    /// Whether the certificate asserts `cA = TRUE`. An unreadable basicConstraints counts as a
    /// CA, so a leaf can't hide behind a broken extension.
    pub fn is_certificate_authority(self, certificate: &Certificate) -> bool {
        asserts_ca(certificate).unwrap_or(true)
    }

    /// Whether the certificate may sign others: `cA = TRUE`, keyCertSign when keyUsage is
    /// present, and a readable pathLenConstraint. Anything unreadable refuses.
    pub fn may_issue_certificates(self, certificate: &Certificate) -> bool {
        (|| -> Result<bool, Malformed> {
            if !asserts_ca(certificate)? || !key_usage_permits_certificate_signing(certificate)? {
                return Ok(false);
            }
            read_path_length_constraint(certificate)?;
            Ok(true)
        })()
        .unwrap_or(false)
    }

    /// The pathLenConstraint (`None`: unlimited). An unreadable one reads as 0, the strictest.
    pub fn path_length_constraint(self, certificate: &Certificate) -> Option<i64> {
        match read_path_length_constraint(certificate) {
            Ok(limit) => limit,
            Err(Malformed) => Some(0),
        }
    }

    /// The certified AAGUID (`None`: no extension).
    ///
    /// # Errors
    ///
    /// An extension that isn't an OCTET STRING.
    pub fn fido_aaguid(self, certificate: &Certificate) -> Result<Option<Vec<u8>>, Malformed> {
        let Some(extension) = certificate.extension(FIDO_AAGUID_OID) else {
            return Ok(None);
        };
        let element = decode(&extension.der)?;
        Ok(Some(element.octet_string().map_err(|_| Malformed)?.to_vec()))
    }

    /// Whether the AAGUID extension is marked critical (WebAuthn forbids it).
    pub fn fido_aaguid_is_critical(self, certificate: &Certificate) -> bool {
        certificate
            .extension(FIDO_AAGUID_OID)
            .is_some_and(|extension| extension.critical)
    }

    /// Apple's certified nonce (`None`: no extension).
    ///
    /// # Errors
    ///
    /// An extension without a non-empty `[1]` element holding an OCTET STRING.
    pub fn apple_nonce(self, certificate: &Certificate) -> Result<Option<Vec<u8>>, Malformed> {
        let Some(extension) = certificate.extension(APPLE_NONCE_OID) else {
            return Ok(None);
        };
        let element = decode(&extension.der)?;
        let tagged = element.tagged(1).map_err(|_| Malformed)?.ok_or(Malformed)?;
        let first = tagged.children().map_err(|_| Malformed)?.first().ok_or(Malformed)?;
        Ok(Some(first.octet_string().map_err(|_| Malformed)?.to_vec()))
    }
}

fn decode(der: &[u8]) -> Result<DerElement, Malformed> {
    DerDecoder.decode(der).map_err(|_| Malformed)
}

fn asserts_ca(certificate: &Certificate) -> Result<bool, Malformed> {
    let Some(extension) = certificate.extension(BASIC_CONSTRAINTS_OID) else {
        return Ok(false);
    };
    let element = decode(&extension.der)?;
    for child in element.children().map_err(|_| Malformed)? {
        if child.class == TagClass::Universal && child.tag == 1 {
            return child.boolean().map_err(|_| Malformed);
        }
    }
    Ok(false)
}

fn key_usage_permits_certificate_signing(certificate: &Certificate) -> Result<bool, Malformed> {
    let Some(extension) = certificate.extension(KEY_USAGE_OID) else {
        return Ok(true);
    };
    let bits = decode(&extension.der)?;
    if bits.class != TagClass::Universal || bits.tag != 3 || bits.constructed {
        return Err(Malformed);
    }
    let Some(&unused) = bits.contents.first() else {
        return Err(Malformed);
    };
    if unused > 7 {
        return Err(Malformed);
    }
    Ok(bits.contents.get(1).is_some_and(|byte| byte & 0x04 != 0))
}

/// `Ok(None)`: no constraint.
fn read_path_length_constraint(certificate: &Certificate) -> Result<Option<i64>, Malformed> {
    let Some(extension) = certificate.extension(BASIC_CONSTRAINTS_OID) else {
        return Ok(None);
    };
    let element = decode(&extension.der)?;
    for child in element.children().map_err(|_| Malformed)? {
        if child.class != TagClass::Universal || child.tag != 2 {
            continue;
        }
        return match child.integer().map_err(|_| Malformed)? {
            DerInteger::Big(bytes) => {
                if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
                    Err(Malformed)
                } else {
                    Ok(None)
                }
            }
            DerInteger::Small(limit) if limit < 0 => Err(Malformed),
            DerInteger::Small(limit) => Ok(Some(limit)),
        };
    }
    Ok(None)
}
