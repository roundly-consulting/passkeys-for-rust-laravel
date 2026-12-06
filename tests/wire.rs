//! The JSON the browser and the challenge store see, against the PHP twin's fixtures.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::db::Json;
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use passkeys_for_rust_laravel::{
    AttestationConveyance, AuthenticatorAttachment, CeremonyType, ChallengeData, CreationOptions, CredentialDescriptor,
    Passkey, PasskeyResource, RequestOptions, ResidentKey, UserVerification, format_aaguid,
};
use serde_json::{Value, json};

use common::DIR;

fn golden() -> Value {
    testing_for_rust_laravel::goldens::json(DIR, "contract/options.json")
}

fn creation() -> CreationOptions {
    CreationOptions {
        ceremony_id: "ceremony-0001".to_owned(),
        rp_id: "example.com".to_owned(),
        rp_name: "Example \"Inc\" / Ä".to_owned(),
        user_handle: vec![0x5C; 32],
        user_name: "ada@example.com".to_owned(),
        user_display_name: "Ada Lovelace".to_owned(),
        challenge: "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio".to_owned(),
        algorithms: vec![-7, -257, -8],
        timeout_ms: 60_000,
        attestation: AttestationConveyance::Direct,
        user_verification: UserVerification::Preferred,
        exclude_credentials: vec![
            CredentialDescriptor {
                id: vec![0xA1; 20],
                transports: vec!["internal".to_owned(), "hybrid".to_owned()],
            },
            CredentialDescriptor {
                id: vec![0xFF; 3],
                transports: Vec::new(),
            },
        ],
        resident_key: ResidentKey::Preferred,
        authenticator_attachment: Some(AuthenticatorAttachment::CrossPlatform),
    }
}

fn request() -> RequestOptions {
    RequestOptions {
        ceremony_id: "ceremony-0003".to_owned(),
        rp_id: "example.com".to_owned(),
        challenge: "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio".to_owned(),
        timeout_ms: 120_000,
        user_verification: UserVerification::Discouraged,
        allow_credentials: vec![CredentialDescriptor {
            id: vec![0xA1; 20],
            transports: vec!["usb".to_owned()],
        }],
    }
}

#[test]
fn the_creation_options_match_the_php_twin() {
    let golden = golden();
    assert_eq!(creation().to_value(), golden["creation"]);

    let minimal = CreationOptions {
        ceremony_id: "ceremony-0002".to_owned(),
        rp_id: "example.com".to_owned(),
        rp_name: "Example".to_owned(),
        user_handle: vec![0; 16],
        user_name: "42".to_owned(),
        user_display_name: "42".to_owned(),
        challenge: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        algorithms: vec![-7, -257],
        timeout_ms: 1,
        attestation: AttestationConveyance::None,
        user_verification: UserVerification::Required,
        exclude_credentials: Vec::new(),
        resident_key: ResidentKey::Required,
        authenticator_attachment: None,
    };
    assert_eq!(minimal.to_value(), golden["creation_minimal"]);
}

#[test]
fn the_request_options_match_the_php_twin() {
    let golden = golden();
    assert_eq!(request().to_value(), golden["request"]);

    let discoverable = RequestOptions {
        ceremony_id: "ceremony-0004".to_owned(),
        rp_id: "example.com".to_owned(),
        challenge: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        timeout_ms: 60_000,
        user_verification: UserVerification::Required,
        allow_credentials: Vec::new(),
    };
    assert_eq!(discoverable.to_value(), golden["request_discoverable"]);
}

/// PHP's `json_encode` escapes `/` and non-ASCII; the member order and values are the same.
#[test]
fn the_serialized_options_keep_the_php_member_order() -> Result<(), serde_json::Error> {
    let golden = golden();
    let php_creation: Value = serde_json::from_str(golden["creation_bytes"].as_str().unwrap_or_default())?;
    let rust_creation: Value = serde_json::from_str(&serde_json::to_string(&creation())?)?;
    assert_eq!(rust_creation, php_creation);
    let creation_text = serde_json::to_string(&creation())?;
    let keys = [
        "\"ceremonyId\"",
        "\"rp\"",
        "\"user\"",
        "\"challenge\"",
        "\"pubKeyCredParams\"",
        "\"timeout\"",
    ];
    let positions: Vec<usize> = keys.iter().filter_map(|key| creation_text.find(key)).collect();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{creation_text}");

    let php_request: Value = serde_json::from_str(golden["request_bytes"].as_str().unwrap_or_default())?;
    assert_eq!(
        serde_json::from_str::<Value>(&serde_json::to_string(&request())?)?,
        php_request
    );
    Ok(())
}

#[test]
fn the_stored_challenge_matches_the_php_twin() {
    let golden = golden();
    let challenge = ChallengeData {
        challenge: "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio".to_owned(),
        user_verification: UserVerification::Preferred,
        algorithms: vec![-7, -257],
        type_: CeremonyType::Authentication,
        user_handle: Some("XFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFw".to_owned()),
        allowed_credential_hashes: vec![Passkey::hash_credential_id("obLD1OX2BxgpOktcbX6PkBI0Vng")],
    };
    assert_eq!(challenge.to_value(), golden["challenge"]);
    assert_eq!(ChallengeData::from_value(&golden["challenge"]), Some(challenge));

    let partial =
        ChallengeData::from_value(&json!({"challenge": "abc", "algorithms": [-7, "-257", null], "type": "nope"}));
    assert_eq!(
        partial.map(|data| data.to_value()),
        Some(golden["challenge_from_partial"].clone())
    );
    assert_eq!(ChallengeData::from_value(&json!("not an object")), None);
    assert_eq!(
        ChallengeData::from_value(&json!({"user_verification": "sometimes"})),
        None
    );
}

#[laravel::test(app = common::create)]
async fn the_resource_matches_the_php_twin(app: Application) -> laravel::Result<()> {
    let golden = testing_for_rust_laravel::goldens::json(DIR, "contract/resource.json");
    app.travel_to("2026-10-02T08:00:00Z".parse::<Timestamp>()?);
    let ada = common::user("Ada", "ada@example.com").await?;
    let used = create!(Passkey {
        authenticatable_type: "user",
        authenticatable_id: ada.id,
        credential_id: "obLD1OX2BxgpOktcbX6PkBI0Vng",
        credential_id_hash: Passkey::hash_credential_id("obLD1OX2BxgpOktcbX6PkBI0Vng"),
        public_key: "pQ",
        user_handle: "aGFuZGxl",
        name: Some("Laptop".to_owned()),
        aaguid: Some(laravel::str::Uuid::parse_str("adce0002-35bc-c60a-648b-0b25f1f05503")?),
        sign_count: 7_i64,
        attestation_type: Some("basic".to_owned()),
        transports: Some(Json(vec!["usb".to_owned(), "nfc".to_owned()])),
        backup_eligible: true,
        backup_state: false,
        last_used_at: Some("2026-10-03T09:30:15Z".parse::<Timestamp>()?),
    })
    .await?;
    let fresh = create!(Passkey {
        authenticatable_type: "user",
        authenticatable_id: ada.id,
        credential_id: "AAAA",
        credential_id_hash: Passkey::hash_credential_id("AAAA"),
        public_key: "pQ",
        user_handle: "aGFuZGxl",
        transports: Some(Json(Vec::<String>::new())),
        sign_count: 0_i64,
        backup_eligible: true,
        backup_state: true,
    })
    .await?;

    let mut rendered = Vec::new();
    for (index, passkey) in [used, fresh].iter().enumerate() {
        let mut value = serde_json::to_value(PasskeyResource::from(passkey))?;
        value["id"] = json!(index + 1);
        rendered.push(value);
    }
    assert_eq!(Value::Array(rendered.clone()), golden["passkeys"]);
    testing_for_rust_laravel::json::assert_no_class_names(&Value::Array(rendered));

    assert_eq!(format_aaguid(Some(&[0; 16])), None);
    assert_eq!(format_aaguid(Some(b"abc")), None);
    let bytes = [
        0xad, 0xce, 0x00, 0x02, 0x35, 0xbc, 0xc6, 0x0a, 0x64, 0x8b, 0x0b, 0x25, 0xf1, 0xf0, 0x55, 0x03,
    ];
    assert_eq!(json!(format_aaguid(Some(&bytes))), golden["aaguid"]["bytes"]);
    assert_eq!(
        json!(Passkey::hash_credential_id("obLD1OX2BxgpOktcbX6PkBI0Vng")),
        golden["credential_id_hash"]
    );
    Ok(())
}
