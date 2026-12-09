//! One-shot Android Credential Manager operations against a managed vault.

use std::path::Path;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use mykeepass_core::managed::ManagedVaultStore;
use mykeepass_core::{LocalBackupStore, MasterCredentials, VaultService};
use mykeepass_kdbx::KeyFile;
use mykeepass_kdbx::model::{Entry, EntryValue, FIELD_TITLE, FIELD_URL, FIELD_USERNAME, Group};
use mykeepass_passkey::{
    AssertionRequest, PasskeyRecord, RegistrationRequest, create_passkey_with_client_data,
    matches_passkey, sign_assertion_with_client_data, validate_rp_id_for_origin,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::shell::mobile_app_paths;

type ProviderResult<T> = Result<T, &'static str>;

const INVALID_REQUEST: &str = "Invalid passkey request";
const NO_MATCH: &str = "No matching passkey in this vault";
const UNAUTHORIZED: &str = "This app is not authorized to use passkeys for this domain.";

pub(crate) fn list_vaults(data_dir: &Path) -> ProviderResult<Value> {
    let store = ManagedVaultStore::open(mobile_app_paths(data_dir).managed_dir)
        .map_err(|_| "Could not open the vault registry")?;
    let vaults = store
        .list()
        .map_err(|_| "Could not read the vault registry")?;
    Ok(Value::Array(
        vaults
            .into_iter()
            .filter(|vault| {
                store
                    .working_path(&vault.id)
                    .is_ok_and(|path| path.is_file())
            })
            .map(|vault| json!({"id": vault.id, "name": vault.name}))
            .collect(),
    ))
}

pub(crate) struct Operation<'a> {
    pub data_dir: &'a Path,
    pub vault_id: &'a str,
    pub password: SecretString,
    pub key_file: Option<&'a [u8]>,
    pub request: &'a str,
    pub client_data_hash: Option<[u8; 32]>,
}

impl Operation<'_> {
    pub(crate) fn perform(
        self,
        select: impl FnOnce(Value) -> Option<usize>,
        alive: impl Fn() -> bool,
    ) -> ProviderResult<Value> {
        let request: Value = serde_json::from_str(self.request).map_err(|_| INVALID_REQUEST)?;
        let create = request["create"].as_bool().ok_or(INVALID_REQUEST)?;
        let options = &request["options"];
        let rp = required(if create {
            &options["rp"]["id"]
        } else {
            &options["rpId"]
        })?;
        let origin = required(&request["origin"])?;
        let client_origin = required(&request["clientOrigin"])?;
        let rp_id = validate_rp_id_for_origin(origin, rp).map_err(|_| INVALID_REQUEST)?;
        if let Some(identity) = request.get("androidApp") {
            authorize_android_app(&rp_id, identity)?;
        }
        if !alive() {
            return Err("Passkey request cancelled");
        }
        let challenge = required(&options["challenge"])?;
        if decode(challenge)?.is_empty() {
            return Err(INVALID_REQUEST);
        }
        let client_data = json!({
            "type": if create { "webauthn.create" } else { "webauthn.get" },
            "challenge": challenge,
            "origin": client_origin,
            "crossOrigin": false,
        });
        let client_data = serde_json::to_vec(&client_data).map_err(|_| INVALID_REQUEST)?;

        let hash = self.client_data_hash;
        let mut vault = self.open_vault()?;
        if !alive() {
            return Err("Passkey request cancelled");
        }
        if create {
            register(
                &mut vault,
                options,
                &rp_id,
                origin,
                challenge,
                &client_data,
                alive,
            )
        } else {
            let allowed = credential_ids(&options["allowCredentials"])?;
            let candidates = records(&vault, &rp_id, &allowed)?;
            if candidates.is_empty() {
                return Err(NO_MATCH);
            }
            let accounts = candidates
                .iter()
                .map(|record| json!(record.username))
                .collect();
            let index = select(Value::Array(accounts)).ok_or("Passkey request cancelled")?;
            let record = candidates.get(index).ok_or(NO_MATCH)?;
            if !alive() {
                return Err("Passkey request cancelled");
            }
            let assertion = sign_assertion_with_client_data(
                record,
                &AssertionRequest {
                    origin: origin.to_owned(),
                    rp_id,
                    challenge_b64url: challenge.to_owned(),
                    cross_origin: false,
                    user_verified: true,
                },
                &client_data,
                hash,
            )
            .map_err(|_| "Could not sign the passkey request")?;
            Ok(json!({
                "id": assertion.credential_id_b64url,
                "rawId": assertion.credential_id_b64url,
                "type": "public-key",
                "authenticatorAttachment": "platform",
                "clientExtensionResults": {},
                "response": {
                    "authenticatorData": assertion.authenticator_data_b64url,
                    "clientDataJSON": assertion.client_data_json_b64url,
                    "signature": assertion.signature_b64url,
                    "userHandle": assertion.user_handle_b64url,
                }
            }))
        }
    }

    fn open_vault(self) -> ProviderResult<VaultService> {
        let paths = mobile_app_paths(self.data_dir);
        let store = ManagedVaultStore::open(paths.managed_dir)
            .map_err(|_| "Could not open the vault registry")?;
        let lease = store
            .try_lease()
            .map_err(|_| "Another vault operation is in progress. Try again.")?;
        let path = store
            .working_path(self.vault_id)
            .map_err(|_| "Invalid vault selection")?;
        let mut credentials = MasterCredentials::new().with_password(self.password);
        if let Some(bytes) = self.key_file {
            let key_file = KeyFile::parse(bytes).map_err(|_| "Invalid key file")?;
            credentials = credentials.with_key_file(key_file);
        }
        let backup = std::sync::Arc::new(LocalBackupStore::new(paths.backup_dir, 10));
        let mut vault = VaultService::new().with_backup_store(backup);
        vault.hold_managed_lease(lease);
        vault
            .open_file(&path, credentials)
            .map_err(|_| "Could not unlock the vault. Check the password and key file.")?;
        Ok(vault)
    }
}

fn authorize_android_app(rp: &str, identity: &Value) -> ProviderResult<()> {
    let package = identity["package"].as_str().ok_or(UNAUTHORIZED)?;
    let fingerprints = identity["fingerprints"].as_array().ok_or(UNAUTHORIZED)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| UNAUTHORIZED)?;
    let statements = runtime.block_on(asset_links(rp))?;
    if statements.iter().any(|statement| {
        let target = &statement["target"];
        target["namespace"].as_str() == Some("android_app")
            && target["package_name"].as_str() == Some(package)
            && statement["relation"].as_array().is_some_and(|relations| {
                relations.iter().any(|relation| {
                    relation.as_str() == Some("delegate_permission/common.get_login_creds")
                })
            })
            && target["sha256_cert_fingerprints"]
                .as_array()
                .is_some_and(|allowed| {
                    allowed.iter().filter_map(Value::as_str).any(|allowed| {
                        fingerprints
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|fingerprint| fingerprint.eq_ignore_ascii_case(allowed))
                    })
                })
    }) {
        Ok(())
    } else {
        Err(UNAUTHORIZED)
    }
}

async fn asset_links(rp: &str) -> ProviderResult<Vec<Value>> {
    const MAX_BYTES: usize = 128 * 1024;
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| UNAUTHORIZED)?;
    let mut response = client
        .get(format!("https://{rp}/.well-known/assetlinks.json"))
        .send()
        .await
        .map_err(|_| UNAUTHORIZED)?;
    if response.status() != reqwest::StatusCode::OK
        || !response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(UNAUTHORIZED);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNAUTHORIZED)? {
        if bytes.len() + chunk.len() > MAX_BYTES {
            return Err(UNAUTHORIZED);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| UNAUTHORIZED)
}

fn register(
    vault: &mut VaultService,
    options: &Value,
    rp_id: &str,
    origin: &str,
    challenge: &str,
    client_data: &[u8],
    alive: impl Fn() -> bool,
) -> ProviderResult<Value> {
    let exclude = credential_ids(&options["excludeCredentials"])?;
    if !exclude.is_empty() && !records(vault, rp_id, &exclude)?.is_empty() {
        return Err("This account already has a passkey in the vault");
    }
    if options["authenticatorSelection"]["authenticatorAttachment"].as_str()
        == Some("cross-platform")
    {
        return Err("This request requires a roaming security key");
    }
    let params = options["pubKeyCredParams"]
        .as_array()
        .ok_or(INVALID_REQUEST)?;
    let user_id = decode(required(&options["user"]["id"])?)?;
    if !(1..=64).contains(&user_id.len()) {
        return Err(INVALID_REQUEST);
    }
    let (record, registration) = create_passkey_with_client_data(
        &RegistrationRequest {
            origin: origin.to_owned(),
            rp_id: rp_id.to_owned(),
            rp_name: options["rp"]["name"].as_str().map(str::to_owned),
            user_id,
            user_name: required(&options["user"]["name"])?.to_owned(),
            user_display_name: options["user"]["displayName"].as_str().map(str::to_owned),
            challenge_b64url: challenge.to_owned(),
            pub_key_cred_params: params
                .iter()
                .filter(|param| param["type"].as_str() == Some("public-key"))
                .filter_map(|param| param["alg"].as_i64())
                .collect(),
            cross_origin: false,
            user_verified: true,
        },
        client_data,
    )
    .map_err(|_| "Could not generate a compatible passkey")?;
    if !alive() {
        return Err("Passkey request cancelled");
    }
    let attrs = record.to_attributes();
    let mut entry = Entry::new();
    entry.set_plain_field(FIELD_TITLE, rp_id.to_owned());
    entry.set_plain_field(FIELD_USERNAME, record.username.clone());
    entry.set_plain_field(FIELD_URL, origin.to_owned());
    for (name, value) in attrs.plain {
        entry.set_plain_field(name, value);
    }
    entry.set_protected_field(
        attrs.protected_private_key.0,
        SecretString::from(attrs.protected_private_key.1.to_string()),
    );
    let root = vault.database().map_err(|_| "Vault is locked")?.root.uuid;
    vault
        .add_entry(root, entry)
        .map_err(|_| "Could not add the passkey to the vault")?;
    vault
        .save()
        .map_err(|_| "Could not save the passkey to the vault")?;
    let extensions = if options["extensions"]["credProps"].as_bool() == Some(true) {
        json!({"credProps": {"rk": true}})
    } else {
        json!({})
    };
    Ok(json!({
        "id": registration.credential_id_b64url,
        "rawId": registration.credential_id_b64url,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "clientExtensionResults": extensions,
        "response": {
            "attestationObject": registration.attestation_object_b64url,
            "clientDataJSON": registration.client_data_json_b64url,
            "authenticatorData": registration.authenticator_data_b64url,
            "publicKey": registration.public_key_spki_b64url,
            "publicKeyAlgorithm": registration.public_key_algorithm,
            "transports": registration.transports,
        }
    }))
}

fn records(
    vault: &VaultService,
    rp: &str,
    allowed: &[Vec<u8>],
) -> ProviderResult<Vec<PasskeyRecord>> {
    let database = vault.database().map_err(|_| "Vault is locked")?;
    let recycle_bin = database
        .meta
        .recycle_bin_enabled
        .then_some(database.meta.recycle_bin_uuid);
    let mut result = Vec::new();
    collect_records(&database.root, recycle_bin, rp, allowed, &mut result);
    Ok(result)
}

fn collect_records(
    group: &Group,
    recycle_bin: Option<Uuid>,
    rp: &str,
    allowed: &[Vec<u8>],
    result: &mut Vec<PasskeyRecord>,
) {
    if Some(group.uuid) == recycle_bin {
        return;
    }
    result.extend(
        group
            .entries
            .iter()
            .filter(|entry| entry.has_passkey())
            .filter_map(|entry| {
                PasskeyRecord::from_attributes(|key| entry.get_field(key).map(EntryValue::expose))
                    .ok()
                    .filter(|record| matches_passkey(record, rp, allowed))
            }),
    );
    for child in &group.groups {
        collect_records(child, recycle_bin, rp, allowed, result);
    }
}

fn credential_ids(value: &Value) -> ProviderResult<Vec<Vec<u8>>> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    value
        .as_array()
        .ok_or(INVALID_REQUEST)?
        .iter()
        .map(|item| {
            if item["type"].as_str() != Some("public-key") {
                return Err(INVALID_REQUEST);
            }
            decode(required(&item["id"])?)
        })
        .collect()
}

fn required(value: &Value) -> ProviderResult<&str> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(INVALID_REQUEST)
}

fn decode(data: &str) -> ProviderResult<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(data).map_err(|_| INVALID_REQUEST)
}
