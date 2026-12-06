//! The PHP twin's contract fixtures: the schema, the options and resource JSON, and every recorded
//! registration and sign-in verdict (accepted and tampered), replayed through the real actions.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::db::Json;
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use passkeys_for_rust_laravel::actions::{VerifyAuthentication, VerifyRegistration};
use passkeys_for_rust_laravel::attestation::AttestationFormats;
use passkeys_for_rust_laravel::{
    AttestationConveyance, AttestationTrust, AuthenticationExpectation, AuthenticationResponse, CacheChallengeStore,
    ChallengeData, ChallengeStore, Passkey, PasskeyAuthenticated, PasskeyOwners, PasskeyRegistered, PasskeySettings,
    PasskeySignCountRegressed, PasskeysError, RegistrationResponse, SignCountPolicy,
};
use serde_json::{Map, Value, json};

use common::{DIR, User, client_with_handle, user_with_handle};

#[laravel::test(app = common::create)]
async fn the_schema_matches_the_php_twin(app: Application) -> laravel::Result<()> {
    let _ = &app;
    // The golden is the PHP twin's SQLite schema; the PostgreSQL leg checks behaviour only.
    if !common::on_sqlite()? {
        return Ok(());
    }
    testing_for_rust_laravel::schema::assert_matches_golden(DIR, "contract/schema.sqlite.json", &["passkeys"]).await
}

fn golden_cases(name: &str) -> Vec<Value> {
    testing_for_rust_laravel::goldens::json(DIR, name)["cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

static ANCHOR_FILES: AtomicUsize = AtomicUsize::new(0);

/// The case's settings over the contract base (relying party `example.com`), as the PHP twin's
/// `passkeysContractConfigure` sets them. Anchor PEMs go to temporary files.
fn settings_for(config: &Value) -> laravel::Result<PasskeySettings> {
    let mut settings = PasskeySettings::current()?;
    let get = |key: &str| config.get(key).filter(|value| !value.is_null());
    settings.rp_id = Some("example.com".to_owned());
    settings.origins = vec!["https://example.com".to_owned()];
    settings.allow_cross_origin = get("allow_cross_origin").and_then(Value::as_bool).unwrap_or(false);
    settings.algorithms = get("algorithms").and_then(Value::as_array).map_or_else(
        || vec![-7, -257],
        |list| list.iter().filter_map(Value::as_i64).collect(),
    );
    settings.attestation = get("attestation")
        .and_then(Value::as_str)
        .and_then(AttestationConveyance::from_value)
        .unwrap_or(AttestationConveyance::None);
    settings.attestation_trust = get("attestation_trust")
        .and_then(Value::as_str)
        .and_then(AttestationTrust::from_value)
        .unwrap_or(AttestationTrust::Ignore);
    settings.reject_unknown_fmt = get("reject_unknown_fmt").and_then(Value::as_bool).unwrap_or(false);
    settings.attestation_clock_skew = get("attestation_clock_skew").and_then(Value::as_i64).unwrap_or(60);
    settings.allowed_aaguids = get("aaguids_allowed")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |list| {
            list.iter().filter_map(Value::as_str).map(str::to_lowercase).collect()
        });
    settings.sign_count_policy = get("sign_count_policy")
        .and_then(Value::as_str)
        .and_then(SignCountPolicy::from_value)
        .unwrap_or(SignCountPolicy::Flag);
    settings.attestation_default_anchors = get("default_anchors").and_then(Value::as_bool).unwrap_or(true);
    let mut paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(anchors) = get("anchors").and_then(Value::as_object) {
        for (format, pems) in anchors {
            for pem in pems.as_array().into_iter().flatten().filter_map(Value::as_str) {
                let index = ANCHOR_FILES.fetch_add(1, Ordering::SeqCst);
                let path = std::env::temp_dir().join(format!("passkeys-contract-{}-{index}.pem", std::process::id()));
                std::fs::write(&path, pem)?;
                paths
                    .entry(format.clone())
                    .or_default()
                    .push(path.to_string_lossy().into_owned());
            }
        }
    }
    settings.attestation_anchor_paths = paths;
    Ok(settings)
}

async fn reset() -> laravel::Result<()> {
    laravel::db::table("passkeys").delete().await?;
    laravel::db::table("users").delete().await?;
    laravel::db::table("clients").delete().await?;
    laravel::cache::manager().default_store()?.flush().await?;
    Ok(())
}

fn failure(error: &PasskeysError) -> Map<String, Value> {
    let mut verdict = Map::new();
    verdict.insert("ok".to_owned(), json!(false));
    verdict.insert("error".to_owned(), json!(error.kind()));
    verdict.insert("message".to_owned(), json!(error.to_string()));
    verdict
}

/// The dispatched events, grouped by type as the PHP twin lists them.
fn events(fake: &laravel::event::EventFake) -> Value {
    let mut events = Vec::new();
    for _ in fake.dispatched::<PasskeyRegistered>() {
        events.push(json!({"event": "PasskeyRegistered"}));
    }
    for event in fake.dispatched::<PasskeySignCountRegressed>() {
        events.push(json!({"event": "PasskeySignCountRegressed", "stored": event.stored, "received": event.received}));
    }
    for _ in fake.dispatched::<PasskeyAuthenticated>() {
        events.push(json!({"event": "PasskeyAuthenticated"}));
    }
    Value::Array(events)
}

fn zulu(moment: Option<Timestamp>) -> Value {
    moment.map_or(Value::Null, |moment| {
        json!(moment.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
    })
}

fn travel(app: &Application, now: &Value) -> laravel::Result<()> {
    let now: Timestamp = now.as_str().unwrap_or_default().parse()?;
    app.travel_to(now);
    Ok(())
}

async fn register(app: &Application, case: &Value) -> laravel::Result<Value> {
    reset().await?;
    let settings = settings_for(&case["config"])?;
    travel(app, &case["now"])?;
    let user = user_with_handle(case["user_handle"].as_str().unwrap_or_default()).await?;
    for existing in case["existing"].as_array().into_iter().flatten() {
        let mut row = Passkey::factory()
            .for_owner(
                &package_toolkit_for_rust_laravel::reference::ModelRef::new("user", user.id),
                "existing-handle",
            )
            .with_credential_id(existing["credential_id"].as_str().unwrap_or_default())
            .create()
            .await?;
        if existing["trashed"].as_bool() == Some(true) {
            row.trash().await?;
        }
    }
    let store: Arc<dyn ChallengeStore> = Arc::new(CacheChallengeStore::new(None));
    if let Some(challenge) = ChallengeData::from_value(&case["challenge"]) {
        store
            .put(case["ceremony_id"].as_str().unwrap_or_default(), &challenge, 300)
            .await?;
    }

    let fake = laravel::event::fake();
    let action = VerifyRegistration::new(settings, store, Arc::new(AttestationFormats::default()));
    let outcome = match RegistrationResponse::from_value(&case["response"]) {
        Ok(response) => action.execute(&user, &response, case["passkey_name"].as_str()).await,
        Err(error) => Err(error),
    };
    let verdict = match outcome {
        Err(error) => {
            let mut verdict = failure(&error);
            verdict.insert("events".to_owned(), events(&fake));
            Value::Object(verdict)
        }
        Ok(passkey) => {
            let passkey = Passkey::query()
                .filter(Passkey::id.eq(passkey.id))
                .first()
                .await?
                .ok_or_else(|| laravel::Error::msg("the passkey wasn't stored"))?;
            json!({
                "ok": true,
                "passkey": {
                    "credential_id": passkey.credential_id,
                    "credential_id_hash": passkey.credential_id_hash,
                    "public_key": passkey.public_key,
                    "user_handle": passkey.user_handle,
                    "transports": passkey.transport_list(),
                    "aaguid": passkey.aaguid.map(|aaguid| aaguid.to_string()),
                    "sign_count": passkey.sign_count,
                    "name": passkey.name,
                    "attestation_format": passkey.attestation_format,
                    "attestation_type": passkey.attestation_type,
                    "backup_eligible": passkey.backup_eligible,
                    "backup_state": passkey.backup_state,
                    "last_used_at": zulu(passkey.last_used_at),
                },
                "events": events(&fake),
            })
        }
    };
    drop(fake);
    reset().await?;
    Ok(verdict)
}

#[laravel::test(app = common::create)]
async fn every_php_registration_verdict_replays(app: Application) -> laravel::Result<()> {
    let cases = golden_cases("contract/registration.json");
    assert!(cases.len() > 100, "the registration golden lost its cases");
    for case in &cases {
        let actual = register(&app, case).await?;
        assert_eq!(actual, case["verdict"], "registration case: {}", case["name"]);
    }
    Ok(())
}

// One replay step per PHP stage, in the PHP order; splitting it would scatter the case.
#[allow(clippy::too_many_lines)]
async fn authenticate(app: &Application, case: &Value) -> laravel::Result<Value> {
    reset().await?;
    let settings = settings_for(&case["config"])?;
    travel(app, &case["now"])?;

    let mut owners: Vec<Option<(String, i64)>> = Vec::new();
    for owner in case["owners"].as_array().into_iter().flatten() {
        let handle = owner["handle"].as_str().unwrap_or_default();
        owners.push(match owner["type"].as_str() {
            Some("user") => Some(("user".to_owned(), user_with_handle(handle).await?.id)),
            Some("client") => Some(("client".to_owned(), client_with_handle(handle).await?.id)),
            _ => None,
        });
    }

    let mut passkeys = Vec::new();
    for stored in case["stored"].as_array().into_iter().flatten() {
        let index = usize::try_from(stored["owner"].as_u64().unwrap_or_default()).unwrap_or_default();
        let spec = &case["owners"][index];
        let (kind, id) = owners
            .get(index)
            .cloned()
            .flatten()
            .unwrap_or_else(|| (spec["type"].as_str().unwrap_or_default().to_owned(), 999_999));
        let credential_id = stored["credential_id"].as_str().unwrap_or_default();
        let mut row = create!(Passkey {
            authenticatable_type: kind,
            authenticatable_id: id,
            credential_id: credential_id.to_owned(),
            credential_id_hash: Passkey::hash_credential_id(credential_id),
            public_key: stored["public_key"].as_str().unwrap_or_default().to_owned(),
            user_handle: stored["user_handle"].as_str().unwrap_or_default().to_owned(),
            transports: Some(Json(vec!["internal".to_owned()])),
            sign_count: stored["sign_count"].as_i64().unwrap_or_default(),
            attestation_format: Some("none".to_owned()),
            backup_eligible: stored["backup_eligible"].as_bool().unwrap_or_default(),
            backup_state: stored["backup_state"].as_bool().unwrap_or_default(),
        })
        .await?;
        if stored["trashed"].as_bool() == Some(true) {
            row.trash().await?;
        }
        passkeys.push(row);
    }

    for (index, owner) in case["owners"].as_array().into_iter().flatten().enumerate() {
        if owner["deleted"].as_bool() == Some(true)
            && let Some(Some((kind, id))) = owners.get(index)
        {
            let table = if kind == "user" { "users" } else { "clients" };
            laravel::db::table(table.to_owned())
                .filter(laravel::db::col("id").eq(*id))
                .delete()
                .await?;
        }
    }

    let store: Arc<dyn ChallengeStore> = Arc::new(CacheChallengeStore::new(None));
    let ceremony_id = case["ceremony_id"].as_str();
    if let (Some(ceremony_id), Some(challenge)) = (ceremony_id, ChallengeData::from_value(&case["challenge"])) {
        store.put(ceremony_id, &challenge, 300).await?;
    }

    let expect = match &case["expectation"] {
        Value::Null => None,
        expectation => {
            if let Some(owner_type) = expectation["owner_type"].as_str() {
                Some(AuthenticationExpectation::owner_type(owner_type))
            } else {
                let index = usize::try_from(expectation["owner"].as_u64().unwrap_or_default()).unwrap_or_default();
                owners
                    .get(index)
                    .cloned()
                    .flatten()
                    .map(|(owner_type, id)| AuthenticationExpectation {
                        owner_type,
                        owner_key: Some(id),
                    })
            }
        }
    };

    let registry: Arc<PasskeyOwners> = Arc::from(laravel::resolve::<PasskeyOwners>().await?);
    let fake = laravel::event::fake();
    let action = VerifyAuthentication::new(settings, Arc::clone(&store), registry);
    let outcome = match AuthenticationResponse::from_value(&case["response"]) {
        Ok(response) => action.execute(&response, expect.as_ref()).await,
        Err(error) => Err(error),
    };
    let mut verdict = match outcome {
        Ok(passkey) => {
            let mut verdict = Map::new();
            verdict.insert("ok".to_owned(), json!(true));
            verdict.insert(
                "passkey".to_owned(),
                json!(passkeys.iter().position(|row| row.id == passkey.id)),
            );
            verdict
        }
        Err(error) => failure(&error),
    };
    verdict.insert("events".to_owned(), events(&fake));
    drop(fake);
    let challenge_left = match ceremony_id {
        Some(ceremony_id) => {
            laravel::cache::manager()
                .default_store()?
                .has(&format!("passkeys:challenge:{ceremony_id}"))
                .await?
        }
        None => false,
    };
    verdict.insert("challenge_left".to_owned(), json!(challenge_left));
    let mut stored = Vec::new();
    for row in &passkeys {
        let fresh = Passkey::query()
            .filter(Passkey::id.eq(row.id))
            .first()
            .await?
            .ok_or_else(|| laravel::Error::msg("a stored passkey vanished"))?;
        stored.push(json!({
            "sign_count": fresh.sign_count,
            "backup_state": fresh.backup_state,
            "last_used_at": zulu(fresh.last_used_at),
        }));
    }
    verdict.insert("stored".to_owned(), Value::Array(stored));
    reset().await?;
    Ok(Value::Object(verdict))
}

#[laravel::test(app = common::create)]
async fn every_php_authentication_verdict_replays(app: Application) -> laravel::Result<()> {
    let cases = golden_cases("contract/authentication.json");
    assert!(cases.len() > 40, "the authentication golden lost its cases");
    for case in &cases {
        let actual = authenticate(&app, case).await?;
        assert_eq!(actual, case["verdict"], "authentication case: {}", case["name"]);
    }
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_users_fixture_is_a_passkey_owner(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let user: User = user_with_handle("aGFuZGxl").await?;
    assert_eq!(
        passkeys_for_rust_laravel::HasPasskeys::passkey_user_handle(&user).await?,
        "aGFuZGxl"
    );
    Ok(())
}
