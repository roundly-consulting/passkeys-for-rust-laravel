use crypto_for_rust_laravel::x509::{Certificate, Chain};

use crate::config::PasskeySettings;
use crate::error::{ConfigurationProblem, PasskeysError, Result};

/// The roots shipped in `resources/roots/<format>/*.pem`, in file-name order.
const SHIPPED: &[(&str, &str, &str)] = &[
    (
        "android-key",
        "resources/roots/android-key/google-hardware-attestation-2016.pem",
        include_str!("../../resources/roots/android-key/google-hardware-attestation-2016.pem"),
    ),
    (
        "android-key",
        "resources/roots/android-key/google-hardware-attestation-2019.pem",
        include_str!("../../resources/roots/android-key/google-hardware-attestation-2019.pem"),
    ),
    (
        "android-key",
        "resources/roots/android-key/google-hardware-attestation-2021.pem",
        include_str!("../../resources/roots/android-key/google-hardware-attestation-2021.pem"),
    ),
    (
        "android-key",
        "resources/roots/android-key/google-hardware-attestation-2022.pem",
        include_str!("../../resources/roots/android-key/google-hardware-attestation-2022.pem"),
    ),
    (
        "android-key",
        "resources/roots/android-key/google-key-attestation-ca1-2025.pem",
        include_str!("../../resources/roots/android-key/google-key-attestation-ca1-2025.pem"),
    ),
    (
        "apple",
        "resources/roots/apple/apple-webauthn-root-ca.pem",
        include_str!("../../resources/roots/apple/apple-webauthn-root-ca.pem"),
    ),
];

/// The trust anchors of one format: the shipped roots (unless `PASSKEYS_ATTESTATION_DEFAULT_ANCHORS`
/// is off), then the host's PEM files (`PASSKEYS_ATTESTATION_ANCHOR_PATHS`), in order.
#[derive(Debug, Clone)]
pub struct AttestationAnchors {
    certificates: Vec<Certificate>,
}

impl AttestationAnchors {
    /// Loads the anchors of `format`.
    ///
    /// # Errors
    ///
    /// [`PasskeysError::InvalidConfiguration`] for a file that can't be read, holds no PEM
    /// certificate, or holds one that doesn't parse.
    pub async fn load(settings: &PasskeySettings, format: &str) -> Result<Self> {
        let mut certificates = Vec::new();
        if settings.attestation_default_anchors {
            for (_, path, contents) in SHIPPED.iter().filter(|(shipped, _, _)| *shipped == format) {
                certificates.extend(certificates_in(format, path, contents)?);
            }
        }
        for path in settings.anchor_paths_for(format) {
            let contents = tokio::fs::read(path).await.map_err(|_| unreadable(format, path))?;
            let contents = String::from_utf8_lossy(&contents);
            certificates.extend(certificates_in(format, path, &contents)?);
        }
        Ok(Self { certificates })
    }

    /// The anchors, in order.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The anchor `path` ends in: one equal to its root, else one that signed its root.
    pub fn anchor_for(&self, path: &Chain) -> Option<&Certificate> {
        let top = path.root();
        self.certificates
            .iter()
            .find(|anchor| anchor.equals(top))
            .or_else(|| self.certificates.iter().find(|anchor| top.is_signed_by(anchor)))
    }
}

fn certificates_in(format: &str, path: &str, contents: &str) -> Result<Vec<Certificate>> {
    let blocks = pem_blocks(contents);
    if blocks.is_empty() {
        return Err(unreadable(format, path));
    }
    blocks
        .into_iter()
        .map(|pem| Certificate::from_pem(pem).map_err(|_| unreadable(format, path)))
        .collect()
}

fn unreadable(format: &str, path: &str) -> PasskeysError {
    ConfigurationProblem::UnreadableAnchor {
        format: format.to_owned(),
        path: path.to_owned(),
    }
    .into()
}

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// The PEM certificate blocks of `contents`, as PHP's
/// `/-----BEGIN CERTIFICATE-----[A-Za-z0-9+\/=\s]+?-----END CERTIFICATE-----/` finds them: a body
/// of at least one base64 or whitespace character, the shortest match, scanning on after each.
pub(crate) fn pem_blocks(contents: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut offset = 0;
    while let Some(found) = contents.get(offset..).and_then(|rest| rest.find(BEGIN)) {
        let start = offset + found;
        let body_start = start + BEGIN.len();
        let body_length = contents
            .get(body_start..)
            .unwrap_or_default()
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(byte) || is_pcre_space(*byte))
            .count();
        let body_end = body_start + body_length;
        if body_length > 0 && contents.get(body_end..).is_some_and(|rest| rest.starts_with(END)) {
            let end = body_end + END.len();
            blocks.push(&contents[start..end]);
            offset = end;
        } else {
            // No match from this BEGIN: PCRE moves one character on and tries again.
            offset = start + 1;
        }
    }
    blocks
}

/// PCRE's `\s`: space, \t, \n, \v, \f, \r.
fn is_pcre_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_blocks_as_the_php_pattern_does() {
        let one = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        assert_eq!(pem_blocks(one), vec![one]);
        assert_eq!(pem_blocks(&format!("junk\n{one}\n{one}\n")).len(), 2);
        assert_eq!(
            pem_blocks("-----BEGIN CERTIFICATE----------END CERTIFICATE-----").len(),
            0
        );
        assert_eq!(
            pem_blocks("-----BEGIN CERTIFICATE-----\nAA*A\n-----END CERTIFICATE-----").len(),
            0
        );
        let nested = format!("-----BEGIN CERTIFICATE-----\n{one}");
        assert_eq!(pem_blocks(&nested), vec![one]);
        assert_eq!(pem_blocks("").len(), 0);
    }
}
