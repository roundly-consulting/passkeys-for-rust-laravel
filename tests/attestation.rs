//! The attestation registry, host formats and the trust ladder's anchor handling.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Arc;

use crypto_for_rust_laravel::cose::{AuthenticatorData, CborDecoder};
use crypto_for_rust_laravel::testing::TestCertificates;
use laravel::testing::prelude::*;
use passkeys_for_rust_laravel::attestation::{
    AttestationAnchors, AttestationFormat, AttestationFormats, AttestationGate, AttestationResult,
    CertificateExtensions, keys_match,
};
use passkeys_for_rust_laravel::data::AttestationObject;
use passkeys_for_rust_laravel::testing::VirtualAuthenticator;
use passkeys_for_rust_laravel::{
    AttestationTrust, AttestationType, ConfigurationProblem, PasskeySettings, PasskeysError,
    RegistrationOptionsOverrides, UntrustedProblem, passkeys, passkeys_for,
};

/// A host format that vouches with a fixed chain.
#[derive(Clone)]
struct Vouching(Option<crypto_for_rust_laravel::x509::Chain>);

impl AttestationFormat for Vouching {
    fn verify(
        &self,
        _: &AttestationObject,
        _: &AuthenticatorData,
        _: &[u8],
    ) -> passkeys_for_rust_laravel::Result<AttestationResult> {
        Ok(match &self.0 {
            Some(chain) => AttestationResult::chained("tpm", AttestationType::AttCa, chain.clone()),
            None => AttestationResult::self_attested("tpm"),
        })
    }
}

fn create_with_tpm() -> Application {
    common::configure_using(common::provider().attestation_format("tpm", Vouching(None)), &[]).create()
}

#[laravel::test(app = create_with_tpm)]
async fn a_host_format_is_listed(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let formats = passkeys().await?.attestation_formats().await?;
    assert!(formats.contains(&"tpm".to_owned()), "{formats:?}");
    Ok(())
}

#[test]
fn formats_register_and_replace_in_order() {
    let mut formats = AttestationFormats::empty();
    assert_eq!(formats.formats(), [] as [String; 0]);
    formats.register("tpm", Vouching(None));
    formats.register("android-key", Vouching(None));
    formats.register("tpm", Vouching(None));
    assert_eq!(formats.formats(), vec!["tpm", "android-key"]);
    assert!(formats.get("tpm").is_some());
    assert!(formats.get("u2f").is_none());
    assert!(format!("{formats:?}").contains("android-key"));
}

/// A real `none` registration's attestation object, renamed to `format`.
async fn registration_parts(format: &str) -> laravel::Result<(AttestationObject, AuthenticatorData)> {
    let ada = common::user("Ada", "ada@example.com").await?;
    let options = passkeys_for(&ada)
        .await?
        .registration_options(RegistrationOptionsOverrides::default())
        .await?;
    let response = VirtualAuthenticator::es256(None, None)?.register(&options, true)?;
    let mut attestation = AttestationObject::from_decoded(CborDecoder.decode(&response.attestation_object)?)?;
    attestation.format = format.to_owned();
    let parsed = AuthenticatorData::parse(&attestation.authenticator_data)?;
    Ok((attestation, parsed))
}

fn gate(settings: &PasskeySettings, verifier: Vouching) -> AttestationGate {
    let mut formats = AttestationFormats::default();
    formats.register("tpm", verifier);
    AttestationGate::new(Arc::new(formats), settings.clone())
}

#[laravel::test(app = common::create)]
async fn the_ladder_runs_a_host_format(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let (attestation, parsed) = registration_parts("tpm").await?;
    let mut settings = PasskeySettings::current()?;

    settings.attestation_trust = AttestationTrust::Ignore;
    let result = gate(&settings, Vouching(None))
        .verify(&attestation, &parsed, &[0; 32])
        .await?;
    assert_eq!(result.type_, AttestationType::None);

    settings.attestation_trust = AttestationTrust::SelfAttested;
    let result = gate(&settings, Vouching(None))
        .verify(&attestation, &parsed, &[0; 32])
        .await?;
    assert_eq!(result.type_, AttestationType::SelfAttested);

    settings.attestation_trust = AttestationTrust::Basic;
    let refused = gate(&settings, Vouching(None))
        .verify(&attestation, &parsed, &[0; 32])
        .await;
    assert!(matches!(
        refused,
        Err(PasskeysError::AttestationUntrusted(
            UntrustedProblem::SelfAttestationRejected { .. }
        ))
    ));

    let unknown = AttestationGate::new(Arc::new(AttestationFormats::default()), settings.clone())
        .verify(&attestation, &parsed, &[0; 32])
        .await;
    let Err(PasskeysError::UnsupportedAttestationFormat { supported, .. }) = unknown else {
        panic!("an unknown format passed: {unknown:?}");
    };
    assert_eq!(supported, vec!["none", "packed", "apple"]);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn basic_trust_needs_a_configured_anchor(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let issued = TestCertificates::chain().length(2).issue()?;
    let (attestation, parsed) = registration_parts("tpm").await?;
    let mut settings = PasskeySettings::current()?;
    settings.attestation_trust = AttestationTrust::Basic;
    let vouching = Vouching(Some(issued.chain.clone()));

    let refused = gate(&settings, vouching.clone())
        .verify(&attestation, &parsed, &[0; 32])
        .await;
    assert!(
        matches!(
            refused,
            Err(PasskeysError::AttestationUntrusted(UntrustedProblem::NoAnchors { .. }))
        ),
        "{refused:?}"
    );

    let missing = std::env::temp_dir().join(format!("passkeys-missing-{}.pem", std::process::id()));
    settings
        .attestation_anchor_paths
        .insert("tpm".to_owned(), vec![missing.to_string_lossy().into_owned()]);
    let unreadable = gate(&settings, vouching.clone())
        .verify(&attestation, &parsed, &[0; 32])
        .await;
    assert!(
        matches!(
            unreadable,
            Err(PasskeysError::InvalidConfiguration(
                ConfigurationProblem::UnreadableAnchor { .. }
            ))
        ),
        "{unreadable:?}"
    );

    let anchor = std::env::temp_dir().join(format!("passkeys-anchor-{}.pem", std::process::id()));
    std::fs::write(&anchor, issued.root().pem())?;
    settings
        .attestation_anchor_paths
        .insert("tpm".to_owned(), vec![anchor.to_string_lossy().into_owned()]);
    let anchored = gate(&settings, vouching)
        .verify(&attestation, &parsed, &[0; 32])
        .await?;
    assert_eq!(anchored.type_, AttestationType::AttCa);

    let other = TestCertificates::chain().length(2).issue()?;
    let stranger = gate(&settings, Vouching(Some(other.chain.clone())))
        .verify(&attestation, &parsed, &[0; 32])
        .await;
    assert!(
        matches!(
            stranger,
            Err(PasskeysError::AttestationUntrusted(
                UntrustedProblem::RootNotAnchored { .. }
            ))
        ),
        "{stranger:?}"
    );
    std::fs::remove_file(anchor)?;
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_shipped_roots_load(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let mut settings = PasskeySettings::current()?;
    assert_eq!(
        AttestationAnchors::load(&settings, "apple").await?.certificates().len(),
        1
    );
    assert_eq!(
        AttestationAnchors::load(&settings, "android-key")
            .await?
            .certificates()
            .len(),
        5
    );
    assert_eq!(
        AttestationAnchors::load(&settings, "packed")
            .await?
            .certificates()
            .len(),
        0
    );
    settings.attestation_default_anchors = false;
    assert_eq!(
        AttestationAnchors::load(&settings, "apple").await?.certificates().len(),
        0
    );
    Ok(())
}

#[test]
fn certificate_extensions_read_ca_flags() -> crypto_for_rust_laravel::Result<()> {
    let issued = TestCertificates::chain().length(3).issue()?;
    let extensions = CertificateExtensions;
    assert!(!extensions.is_certificate_authority(issued.leaf()));
    assert!(extensions.is_certificate_authority(issued.root()));
    assert!(extensions.may_issue_certificates(issued.root()));
    assert!(!extensions.may_issue_certificates(issued.leaf()));
    assert_eq!(extensions.fido_aaguid(issued.leaf()), Ok(None));
    assert!(!extensions.fido_aaguid_is_critical(issued.leaf()));
    assert_eq!(extensions.apple_nonce(issued.leaf()), Ok(None));
    let leaf_key = issued.leaf().public_key()?;
    assert!(keys_match(&leaf_key, &leaf_key));
    assert!(!keys_match(&leaf_key, &issued.root().public_key()?));
    Ok(())
}
