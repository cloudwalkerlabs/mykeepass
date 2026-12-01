//! Reviewed v1 request DTOs. Every string is redacted and wiped on drop.
use crate::wire::{Counter, Integer, List, Text, Token, Uuid, optional};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Credentials {
    pub password: Text<0, 16_384>,
    #[serde(default, deserialize_with = "optional")]
    pub keyfile_transfer: Option<Token>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Mutation {
    pub session: Token,
    pub expected_revision: Counter,
    pub mutation_id: Token,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EngineNegotiate {
    pub versions: List<Integer<1, 18_446_744_073_709_551_615>, 8>,
    pub capabilities: List<Text<1, 128>, 64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EngineStatus {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EngineCancel {
    pub request_id: Text<1, 128>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EngineShutdown {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VaultCreate {
    pub file_handle: Token,
    pub name: Text<1, 128>,
    pub credentials: Credentials,
    pub mutation_id: Token,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VaultUnlock {
    pub file_handle: Token,
    pub credentials: Credentials,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VaultLock {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VaultSnapshot {
    pub session: Token,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum EntriesSearchFilter {
    All,
    Passkeys,
    Attachments,
    RecycleBin,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntriesSearch {
    pub session: Token,
    pub query: Text<0, 1024>,
    #[serde(default, deserialize_with = "optional")]
    pub group_id: Option<Uuid>,
    pub filter: EntriesSearchFilter,
    #[serde(default, deserialize_with = "optional")]
    pub cursor: Option<Token>,
    pub limit: Integer<1, 200>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntryDetails {
    pub session: Token,
    pub entry_id: Uuid,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntryReveal {
    pub session: Token,
    pub entry_id: Uuid,
    pub field: Text<1, 128>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntryUpdatePatch {
    #[serde(default, deserialize_with = "optional")]
    pub title: Option<Text<0, 4096>>,
    #[serde(default, deserialize_with = "optional")]
    pub username: Option<Text<0, 4096>>,
    #[serde(default, deserialize_with = "optional")]
    pub url: Option<Text<0, 4096>>,
    #[serde(default, deserialize_with = "optional")]
    pub notes: Option<Text<0, 65_536>>,
    #[serde(default, deserialize_with = "optional")]
    pub password: Option<Text<0, 16_384>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntryUpdate {
    pub mutation: Mutation,
    pub entry_id: Uuid,
    pub patch: EntryUpdatePatch,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VaultSave {
    pub mutation: Mutation,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MutationStatus {
    pub session: Token,
    pub mutation_id: Token,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum FilesSelectMode {
    Open,
    Create,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum FilesSelectPurpose {
    Vault,
    Keyfile,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FilesSelect {
    pub mode: FilesSelectMode,
    pub purpose: FilesSelectPurpose,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PlatformReplyOutcome {
    Ok,
    Cancelled,
    Failed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PlatformReply {
    pub operation_id: Token,
    pub outcome: PlatformReplyOutcome,
    #[serde(default, deserialize_with = "optional")]
    pub file_handle: Option<Token>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum TransferBeginPurpose {
    Keyfile,
    AttachmentImport,
    AttachmentExport,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum TransferBeginDirection {
    Upload,
    Download,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TransferBegin {
    #[serde(default, deserialize_with = "optional")]
    pub session: Option<Token>,
    pub purpose: TransferBeginPurpose,
    pub direction: TransferBeginDirection,
    pub bytes: Integer<0, 33_554_432>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TransferFinish {
    pub transfer_id: Token,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TransferAbort {
    pub transfer_id: Token,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "method", content = "params", deny_unknown_fields)]
pub enum Command {
    #[serde(rename = "engine.negotiate")]
    EngineNegotiate(EngineNegotiate),
    #[serde(rename = "engine.status")]
    EngineStatus(EngineStatus),
    #[serde(rename = "engine.cancel")]
    EngineCancel(EngineCancel),
    #[serde(rename = "engine.shutdown")]
    EngineShutdown(EngineShutdown),
    #[serde(rename = "vault.create")]
    VaultCreate(VaultCreate),
    #[serde(rename = "vault.unlock")]
    VaultUnlock(VaultUnlock),
    #[serde(rename = "vault.lock")]
    VaultLock(VaultLock),
    #[serde(rename = "vault.snapshot")]
    VaultSnapshot(VaultSnapshot),
    #[serde(rename = "entries.search")]
    EntriesSearch(EntriesSearch),
    #[serde(rename = "entry.details")]
    EntryDetails(EntryDetails),
    #[serde(rename = "entry.reveal")]
    EntryReveal(EntryReveal),
    #[serde(rename = "entry.update")]
    EntryUpdate(EntryUpdate),
    #[serde(rename = "vault.save")]
    VaultSave(VaultSave),
    #[serde(rename = "mutation.status")]
    MutationStatus(MutationStatus),
    #[serde(rename = "files.select")]
    FilesSelect(FilesSelect),
    #[serde(rename = "platform.reply")]
    PlatformReply(PlatformReply),
    #[serde(rename = "transfer.begin")]
    TransferBegin(TransferBegin),
    #[serde(rename = "transfer.finish")]
    TransferFinish(TransferFinish),
    #[serde(rename = "transfer.abort")]
    TransferAbort(TransferAbort),
}

impl Command {
    pub(crate) fn decode(method: &str, params: &str) -> Result<Self, serde_json::Error> {
        match method {
            "engine.negotiate" => serde_json::from_str(params).map(Self::EngineNegotiate),
            "engine.status" => serde_json::from_str(params).map(Self::EngineStatus),
            "engine.cancel" => serde_json::from_str(params).map(Self::EngineCancel),
            "engine.shutdown" => serde_json::from_str(params).map(Self::EngineShutdown),
            "vault.create" => serde_json::from_str(params).map(Self::VaultCreate),
            "vault.unlock" => serde_json::from_str(params).map(Self::VaultUnlock),
            "vault.lock" => serde_json::from_str(params).map(Self::VaultLock),
            "vault.snapshot" => serde_json::from_str(params).map(Self::VaultSnapshot),
            "entries.search" => serde_json::from_str(params).map(Self::EntriesSearch),
            "entry.details" => serde_json::from_str(params).map(Self::EntryDetails),
            "entry.reveal" => serde_json::from_str(params).map(Self::EntryReveal),
            "entry.update" => serde_json::from_str(params).map(Self::EntryUpdate),
            "vault.save" => serde_json::from_str(params).map(Self::VaultSave),
            "mutation.status" => serde_json::from_str(params).map(Self::MutationStatus),
            "files.select" => serde_json::from_str(params).map(Self::FilesSelect),
            "platform.reply" => serde_json::from_str(params).map(Self::PlatformReply),
            "transfer.begin" => serde_json::from_str(params).map(Self::TransferBegin),
            "transfer.finish" => serde_json::from_str(params).map(Self::TransferFinish),
            "transfer.abort" => serde_json::from_str(params).map(Self::TransferAbort),
            _ => Err(<serde_json::Error as serde::de::Error>::custom(
                "unknown method",
            )),
        }
    }

    pub const METHODS: &[&str] = &[
        "engine.negotiate",
        "engine.status",
        "engine.cancel",
        "engine.shutdown",
        "vault.create",
        "vault.unlock",
        "vault.lock",
        "vault.snapshot",
        "entries.search",
        "entry.details",
        "entry.reveal",
        "entry.update",
        "vault.save",
        "mutation.status",
        "files.select",
        "platform.reply",
        "transfer.begin",
        "transfer.finish",
        "transfer.abort",
    ];
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::EntryUpdate(p) => {
                p.patch.title.is_some()
                    || p.patch.username.is_some()
                    || p.patch.url.is_some()
                    || p.patch.notes.is_some()
                    || p.patch.password.is_some()
            }
            Self::PlatformReply(p) => {
                (p.outcome == PlatformReplyOutcome::Ok) == p.file_handle.is_some()
            }
            Self::TransferBegin(p) => {
                p.purpose == TransferBeginPurpose::Keyfile || p.session.is_some()
            }
            _ => true,
        }
    }
}
