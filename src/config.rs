//! The package settings (`PASSKEYS_*`) and the typed, checked view of them every ceremony reads.

use std::collections::BTreeMap;

use laravel::config::Section;
use package_toolkit_for_rust_laravel::config::ConfigError;

use crate::enums::{AttestationConveyance, AttestationTrust, ResidentKey, SignCountPolicy, UserVerification};
use crate::error::{ConfigurationProblem, PasskeysError, Result};

/// The COSE algorithms a relying party may accept: ES256, RS256 and `EdDSA`.
pub const SUPPORTED_ALGORITHMS: [i64; 3] = [-7, -257, -8];

/// The widest attestation clock skew, in seconds.
pub const MAX_ATTESTATION_CLOCK_SKEW: i64 = 3600;

/// The package's settings, read from the environment (the PHP twin's `config/passkeys.php`).
///
/// The env names are the PHP twin's. The keys PHP sets only in its config file get
/// `PASSKEYS_<KEY>` variables (`PASSKEYS_ALGORITHMS`, `PASSKEYS_USER_VERIFICATION`,
/// `PASSKEYS_CHALLENGE_BYTES`, `PASSKEYS_SIGN_COUNT_POLICY`, `PASSKEYS_ATTESTATION_ANCHOR_PATHS`,
/// `PASSKEYS_USER_HANDLE_BYTES`, `PASSKEYS_USER_NAME_ATTRIBUTE`,
/// `PASSKEYS_USER_DISPLAY_NAME_ATTRIBUTE`), and hosts may change any setting in code with
/// `config.section_mut::<PasskeysConfig>()`. [`settings`](Self::settings) checks them together
/// when the application boots, so a typo stops the boot.
#[derive(Clone, Debug, Section)]
#[allow(clippy::struct_excessive_bools, reason = "one switch per PHP config flag")]
pub struct PasskeysConfig {
    /// Run the package migrations (`PASSKEYS_RUN_MIGRATIONS`); off when the host copies them.
    #[env("PASSKEYS_RUN_MIGRATIONS", default = true)]
    pub run_migrations: bool,

    /// The relying party id (`PASSKEYS_RP_ID`); unset, the host of `APP_URL`.
    #[env("PASSKEYS_RP_ID")]
    pub rp_id: Option<String>,

    /// The relying party name (`PASSKEYS_RP_NAME`); unset, `APP_NAME`.
    #[env("PASSKEYS_RP_NAME")]
    pub rp_name: Option<String>,

    /// The allowed origins, comma-separated (`PASSKEYS_ORIGINS`, e.g. `https://example.com`).
    #[env("PASSKEYS_ORIGINS", default = "")]
    pub origins: String,

    /// Whether cross-origin (iframe) ceremonies are accepted (`PASSKEYS_ALLOW_CROSS_ORIGIN`).
    #[env("PASSKEYS_ALLOW_CROSS_ORIGIN", default = false)]
    pub allow_cross_origin: bool,

    /// The COSE algorithms offered, comma-separated, in preference order (`PASSKEYS_ALGORITHMS`;
    /// ES256 `-7`, RS256 `-257`, `EdDSA` `-8`).
    #[env("PASSKEYS_ALGORITHMS", default = "-7,-257")]
    pub algorithms: String,

    /// The ceremony timeout in milliseconds (`PASSKEYS_TIMEOUT_MS`, at least 1).
    #[env("PASSKEYS_TIMEOUT_MS", default = 60_000)]
    pub timeout_ms: i64,

    /// The attestation conveyance (`PASSKEYS_ATTESTATION`: `none`, `indirect`, `direct`).
    #[env("PASSKEYS_ATTESTATION", default = "none")]
    pub attestation: String,

    /// User verification (`PASSKEYS_USER_VERIFICATION`: `required`, `preferred`, `discouraged`).
    #[env("PASSKEYS_USER_VERIFICATION", default = "required")]
    pub user_verification: String,

    /// Resident keys (`PASSKEYS_RESIDENT_KEY`: `required`, `preferred`, `discouraged`).
    #[env("PASSKEYS_RESIDENT_KEY", default = "required")]
    pub resident_key: String,

    /// The cache store holding challenges (`PASSKEYS_CHALLENGE_STORE`); unset, the default store.
    #[env("PASSKEYS_CHALLENGE_STORE")]
    pub challenge_store: Option<String>,

    /// The challenge lifetime in seconds (`PASSKEYS_CHALLENGE_TTL`, at least 1), never shorter
    /// than the ceremony timeout.
    #[env("PASSKEYS_CHALLENGE_TTL", default = 60)]
    pub challenge_ttl: i64,

    /// The challenge size in bytes (`PASSKEYS_CHALLENGE_BYTES`, at least 16).
    #[env("PASSKEYS_CHALLENGE_BYTES", default = 32)]
    pub challenge_bytes: i64,

    /// What a counter that didn't advance does (`PASSKEYS_SIGN_COUNT_POLICY`: `flag`, `reject`).
    #[env("PASSKEYS_SIGN_COUNT_POLICY", default = "flag")]
    pub sign_count_policy: String,

    /// How much an attestation must prove (`PASSKEYS_ATTESTATION_TRUST`: `ignore`, `self`,
    /// `basic`).
    #[env("PASSKEYS_ATTESTATION_TRUST", default = "ignore")]
    pub attestation_trust: String,

    /// Refuse formats without a verifier, and verify known ones, under `ignore` too
    /// (`PASSKEYS_REJECT_UNKNOWN_FMT`).
    #[env("PASSKEYS_REJECT_UNKNOWN_FMT", default = false)]
    pub reject_unknown_fmt: bool,

    /// Trust the shipped Apple and Android roots (`PASSKEYS_ATTESTATION_DEFAULT_ANCHORS`).
    #[env("PASSKEYS_ATTESTATION_DEFAULT_ANCHORS", default = true)]
    pub attestation_default_anchors: bool,

    /// Host trust anchors, `format=path` pairs, comma-separated
    /// (`PASSKEYS_ATTESTATION_ANCHOR_PATHS`, e.g. `packed=/etc/webauthn/vendor-ca.pem`).
    #[env("PASSKEYS_ATTESTATION_ANCHOR_PATHS", default = "")]
    pub attestation_anchor_paths: String,

    /// Seconds of certificate-date leeway (`PASSKEYS_ATTESTATION_CLOCK_SKEW`, 0–3600).
    #[env("PASSKEYS_ATTESTATION_CLOCK_SKEW", default = 60)]
    pub attestation_clock_skew: i64,

    /// The AAGUIDs allowed to register, comma-separated (`PASSKEYS_AAGUIDS_ALLOWED`); empty,
    /// any.
    #[env("PASSKEYS_AAGUIDS_ALLOWED", default = "")]
    pub aaguids_allowed: String,

    /// The host column holding the WebAuthn user handle (`PASSKEYS_USER_HANDLE_COLUMN`).
    #[env("PASSKEYS_USER_HANDLE_COLUMN", default = "passkey_user_handle")]
    pub user_handle_column: String,

    /// The user handle size in bytes (`PASSKEYS_USER_HANDLE_BYTES`, 16–64).
    #[env("PASSKEYS_USER_HANDLE_BYTES", default = 32)]
    pub user_handle_bytes: i64,

    /// The host attribute shown as the account name (`PASSKEYS_USER_NAME_ATTRIBUTE`).
    #[env("PASSKEYS_USER_NAME_ATTRIBUTE", default = "email")]
    pub user_name_attribute: String,

    /// The host attribute shown as the display name (`PASSKEYS_USER_DISPLAY_NAME_ATTRIBUTE`).
    #[env("PASSKEYS_USER_DISPLAY_NAME_ATTRIBUTE", default = "name")]
    pub user_display_name_attribute: String,

    /// The owner key type (`PASSKEYS_KEY_TYPE`: `bigint`, `uuid` or `ulid`, trimmed, any case;
    /// blank means `bigint`). It must be the type this build stores
    /// ([`host_key_type`](crate::host_key_type)): `uuid` and `ulid` need the `uuid-keys` /
    /// `ulid-keys` feature.
    #[env("PASSKEYS_KEY_TYPE", default = "bigint")]
    pub key_type: String,
}

impl PasskeysConfig {
    /// The settings of the running application; the defaults outside one, or in one that doesn't
    /// register [`PasskeysServiceProvider`](crate::PasskeysServiceProvider).
    pub fn current() -> Self {
        Self::registered().unwrap_or_else(|| Self::from_env(&laravel::config::Env::default()))
    }

    /// The running application's section (`None`: no application, or no passkeys provider).
    fn registered() -> Option<Self> {
        if laravel::context::Context::current().is_none() {
            return None;
        }
        laravel::config().get::<Self>().cloned()
    }

    /// The checked settings, falling back to the application's `APP_URL` host and `APP_NAME`.
    ///
    /// # Errors
    ///
    /// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside an
    /// application (use [`settings_for`](Self::settings_for) there), else the first problem, with
    /// the PHP twin's message where it has one.
    pub fn settings(&self) -> Result<PasskeySettings> {
        package_toolkit_for_rust_laravel::app::ensure_running("PasskeysConfig::settings()")?;
        let app = &laravel::config().app;
        self.settings_for(Some(&app.url), Some(&app.name))
    }

    /// The checked settings, with an explicit `APP_URL` and `APP_NAME`.
    ///
    /// # Errors
    ///
    /// The first problem: a key type other than the one this build stores, an unknown enum value, an
    /// out-of-range number, an unsupported algorithm, a trust tier without conveyance, a bad
    /// anchor pair.
    pub fn settings_for(&self, app_url: Option<&str>, app_name: Option<&str>) -> Result<PasskeySettings> {
        crate::keys::check_config(&self.key_type)?;

        let algorithms = algorithms(&self.algorithms)?;
        if let Some(unsupported) = algorithms.iter().find(|alg| !SUPPORTED_ALGORITHMS.contains(alg)) {
            return Err(ConfigurationProblem::UnsupportedAlgorithm(*unsupported).into());
        }

        let attestation_trust = enumeration(
            "PASSKEYS_ATTESTATION_TRUST",
            &self.attestation_trust,
            AttestationTrust::Ignore,
            AttestationTrust::from_value,
            AttestationTrust::ALL,
            AttestationTrust::as_str,
        )?;
        let attestation = enumeration(
            "PASSKEYS_ATTESTATION",
            &self.attestation,
            AttestationConveyance::None,
            AttestationConveyance::from_value,
            AttestationConveyance::ALL,
            AttestationConveyance::as_str,
        )?;
        if attestation_trust != AttestationTrust::Ignore && attestation == AttestationConveyance::None {
            return Err(ConfigurationProblem::ConveyanceMismatch {
                trust: attestation_trust.as_str().to_owned(),
            }
            .into());
        }

        let clock_skew = self.attestation_clock_skew;
        if !(0..=MAX_ATTESTATION_CLOCK_SKEW).contains(&clock_skew) {
            return Err(ConfigurationProblem::InvalidClockSkew {
                seconds: clock_skew.to_string(),
                max: MAX_ATTESTATION_CLOCK_SKEW,
            }
            .into());
        }

        Ok(PasskeySettings {
            rp_id: optional(self.rp_id.as_deref()).or_else(|| app_url.and_then(host_of)),
            rp_name: optional(self.rp_name.as_deref())
                .or_else(|| optional(app_name))
                .unwrap_or_else(|| "Laravel".to_owned()),
            origins: list(&self.origins),
            allow_cross_origin: self.allow_cross_origin,
            algorithms,
            timeout_ms: at_least("PASSKEYS_TIMEOUT_MS", self.timeout_ms, 1)?,
            attestation,
            user_verification: enumeration(
                "PASSKEYS_USER_VERIFICATION",
                &self.user_verification,
                UserVerification::Required,
                UserVerification::from_value,
                UserVerification::ALL,
                UserVerification::as_str,
            )?,
            resident_key: enumeration(
                "PASSKEYS_RESIDENT_KEY",
                &self.resident_key,
                ResidentKey::Required,
                ResidentKey::from_value,
                ResidentKey::ALL,
                ResidentKey::as_str,
            )?,
            challenge_store: optional(self.challenge_store.as_deref()),
            challenge_ttl: at_least("PASSKEYS_CHALLENGE_TTL", self.challenge_ttl, 1)?,
            challenge_bytes: at_least("PASSKEYS_CHALLENGE_BYTES", self.challenge_bytes, 16)?,
            sign_count_policy: enumeration(
                "PASSKEYS_SIGN_COUNT_POLICY",
                &self.sign_count_policy,
                SignCountPolicy::Flag,
                SignCountPolicy::from_value,
                SignCountPolicy::ALL,
                SignCountPolicy::as_str,
            )?,
            attestation_trust,
            reject_unknown_fmt: self.reject_unknown_fmt,
            attestation_default_anchors: self.attestation_default_anchors,
            attestation_anchor_paths: anchor_paths(&self.attestation_anchor_paths)?,
            attestation_clock_skew: clock_skew,
            allowed_aaguids: list(&self.aaguids_allowed)
                .into_iter()
                .map(|aaguid| aaguid.to_lowercase())
                .collect(),
            user_handle_column: non_blank(&self.user_handle_column, "passkey_user_handle"),
            user_handle_bytes: within("PASSKEYS_USER_HANDLE_BYTES", self.user_handle_bytes, 16, 64)?,
            user_name_attribute: non_blank(&self.user_name_attribute, "email"),
            user_display_name_attribute: non_blank(&self.user_display_name_attribute, "name"),
        })
    }
}

/// The checked settings every ceremony reads (the PHP `PasskeyConfig`). Build it with
/// [`PasskeysConfig::settings`]; the fields are public so a test or a host can adjust one copy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools, reason = "one flag per PHP config switch")]
pub struct PasskeySettings {
    /// The relying party id; `None` refuses every ceremony.
    pub rp_id: Option<String>,
    /// The relying party name.
    pub rp_name: String,
    /// The allowed origins; empty refuses every ceremony.
    pub origins: Vec<String>,
    /// Whether cross-origin ceremonies are accepted.
    pub allow_cross_origin: bool,
    /// The offered COSE algorithms, in preference order.
    pub algorithms: Vec<i64>,
    /// The ceremony timeout in milliseconds.
    pub timeout_ms: i64,
    /// The attestation conveyance.
    pub attestation: AttestationConveyance,
    /// User verification.
    pub user_verification: UserVerification,
    /// Resident keys.
    pub resident_key: ResidentKey,
    /// The cache store holding challenges (`None`: the default store).
    pub challenge_store: Option<String>,
    /// The challenge lifetime in seconds.
    pub challenge_ttl: i64,
    /// The challenge size in bytes.
    pub challenge_bytes: i64,
    /// What a counter that didn't advance does.
    pub sign_count_policy: SignCountPolicy,
    /// How much an attestation must prove.
    pub attestation_trust: AttestationTrust,
    /// Refuse formats without a verifier (and verify known ones) under `ignore` too.
    pub reject_unknown_fmt: bool,
    /// Trust the shipped roots.
    pub attestation_default_anchors: bool,
    /// Host trust-anchor PEM files, by format, in order.
    pub attestation_anchor_paths: BTreeMap<String, Vec<String>>,
    /// Seconds of certificate-date leeway.
    pub attestation_clock_skew: i64,
    /// The allowed AAGUIDs, lower-case (empty: any).
    pub allowed_aaguids: Vec<String>,
    /// The host column holding the user handle.
    pub user_handle_column: String,
    /// The user handle size in bytes.
    pub user_handle_bytes: i64,
    /// The host attribute shown as the account name.
    pub user_name_attribute: String,
    /// The host attribute shown as the display name.
    pub user_display_name_attribute: String,
}

impl PasskeySettings {
    /// The settings of the running application.
    ///
    /// # Errors
    ///
    /// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside an
    /// application, [`InvalidConfiguration`](PasskeysError::InvalidConfiguration) in one that
    /// doesn't register [`PasskeysServiceProvider`](crate::PasskeysServiceProvider), else as
    /// [`PasskeysConfig::settings`].
    pub fn current() -> Result<Self> {
        package_toolkit_for_rust_laravel::app::ensure_running("PasskeySettings::current()")?;
        let Some(config) = PasskeysConfig::registered() else {
            return Err(PasskeysError::InvalidConfiguration(ConfigurationProblem::Setting(
                ConfigError::conflict(
                    "The passkeys settings aren't set: register `PasskeysServiceProvider` with the application.",
                ),
            )));
        };
        config.settings()
    }

    /// The challenge lifetime for a ceremony timeout: never shorter than the timeout itself.
    pub fn challenge_ttl_for(&self, timeout_ms: i64) -> i64 {
        let timeout_seconds = timeout_ms.saturating_add(999).div_euclid(1000);
        self.challenge_ttl.max(timeout_seconds)
    }

    /// The relying party id.
    ///
    /// # Errors
    ///
    /// When none is configured.
    pub fn require_rp_id(&self) -> Result<&str> {
        match self.rp_id.as_deref() {
            Some(rp_id) if !rp_id.is_empty() => Ok(rp_id),
            _ => Err(ConfigurationProblem::MissingRpId.into()),
        }
    }

    /// The allowed origins.
    ///
    /// # Errors
    ///
    /// When none is configured.
    pub fn require_origins(&self) -> Result<&[String]> {
        if self.origins.is_empty() {
            return Err(ConfigurationProblem::EmptyOrigins.into());
        }
        Ok(&self.origins)
    }

    /// The host anchor files configured for `format`.
    pub fn anchor_paths_for(&self, format: &str) -> &[String] {
        self.attestation_anchor_paths.get(format).map_or(&[], Vec::as_slice)
    }
}

/// A blank value reads as unset; anything else is kept as written.
fn optional(value: Option<&str>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty()).map(str::to_owned)
}

fn non_blank(value: &str, default: &str) -> String {
    if value.trim().is_empty() {
        default.to_owned()
    } else {
        value.to_owned()
    }
}

/// A comma-separated list: items trimmed, blanks dropped.
fn list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn algorithms(value: &str) -> Result<Vec<i64>> {
    let items = list(value);
    if items.is_empty() {
        return Ok(vec![-7, -257]);
    }
    items
        .iter()
        .map(|item| {
            item.parse::<i64>().map_err(|_| {
                PasskeysError::from(ConfigError::invalid(
                    "PASSKEYS_ALGORITHMS",
                    value,
                    "expected a comma-separated list of COSE algorithm identifiers",
                ))
            })
        })
        .collect()
}

fn anchor_paths(value: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let mut paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pair in list(value) {
        let Some((format, path)) = pair.split_once('=') else {
            return Err(ConfigError::invalid(
                "PASSKEYS_ATTESTATION_ANCHOR_PATHS",
                value,
                "expected format=path pairs, comma-separated",
            )
            .into());
        };
        let (format, path) = (format.trim(), path.trim());
        if format.is_empty() || path.is_empty() {
            return Err(ConfigurationProblem::InvalidValue {
                key: format!("attestation_anchors.paths.{format}"),
                expected: "list_of_non_empty_strings".to_owned(),
                given: format!("\"{path}\""),
            }
            .into());
        }
        paths.entry(format.to_owned()).or_default().push(path.to_owned());
    }
    Ok(paths)
}

fn enumeration<T: Copy>(
    key: &str,
    value: &str,
    default: T,
    parse: fn(&str) -> Option<T>,
    all: &[T],
    name: fn(T) -> &'static str,
) -> Result<T> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    parse(trimmed).ok_or_else(|| {
        let allowed: Vec<&str> = all.iter().map(|value| name(*value)).collect();
        ConfigError::not_one_of(key, value, &allowed).into()
    })
}

fn at_least(key: &str, value: i64, minimum: i64) -> Result<i64> {
    if value < minimum {
        return Err(ConfigError::invalid(key, value, format!("expected an integer of at least {minimum}")).into());
    }
    Ok(value)
}

fn within(key: &str, value: i64, minimum: i64, maximum: i64) -> Result<i64> {
    if !(minimum..=maximum).contains(&value) {
        return Err(ConfigError::invalid(
            key,
            value,
            format!("expected an integer between {minimum} and {maximum}"),
        )
        .into());
    }
    Ok(value)
}

/// The host of a URL, as PHP's `parse_url(.., PHP_URL_HOST)` reads it for an absolute URL.
fn host_of(url: &str) -> Option<String> {
    let rest = if let Some((scheme, rest)) = url.split_once("://") {
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        {
            return None;
        }
        rest
    } else {
        url.strip_prefix("//")?
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = if host_port.starts_with('[') {
        host_port.split_inclusive(']').next().unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    (!host.is_empty()).then(|| host.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_host_of_a_url_as_php_does() {
        assert_eq!(host_of("https://example.com").as_deref(), Some("example.com"));
        assert_eq!(
            host_of("https://user:pw@login.example.com:8443/path?x#y").as_deref(),
            Some("login.example.com")
        );
        assert_eq!(host_of("http://[::1]:8000").as_deref(), Some("[::1]"));
        assert_eq!(host_of("//example.org/x").as_deref(), Some("example.org"));
        assert_eq!(host_of("example.com"), None);
        assert_eq!(host_of("https://"), None);
    }

    #[test]
    fn the_challenge_ttl_covers_the_timeout() {
        let config = PasskeysConfig {
            run_migrations: true,
            rp_id: Some("example.com".to_owned()),
            rp_name: None,
            origins: "https://example.com".to_owned(),
            allow_cross_origin: false,
            algorithms: String::new(),
            timeout_ms: 60_000,
            attestation: String::new(),
            user_verification: String::new(),
            resident_key: String::new(),
            challenge_store: None,
            challenge_ttl: 60,
            challenge_bytes: 32,
            sign_count_policy: String::new(),
            attestation_trust: String::new(),
            reject_unknown_fmt: false,
            attestation_default_anchors: true,
            attestation_anchor_paths: String::new(),
            attestation_clock_skew: 60,
            aaguids_allowed: String::new(),
            user_handle_column: String::new(),
            user_handle_bytes: 32,
            user_name_attribute: String::new(),
            user_display_name_attribute: String::new(),
            key_type: crate::keys::host_key_type().to_owned(),
        };
        let Ok(settings) = config.settings_for(None, None) else {
            panic!("valid settings");
        };
        assert_eq!(settings.challenge_ttl_for(1), 60);
        assert_eq!(settings.challenge_ttl_for(120_001), 121);
        assert_eq!(settings.rp_name, "Laravel");
        assert_eq!(settings.algorithms, vec![-7, -257]);
    }
}
