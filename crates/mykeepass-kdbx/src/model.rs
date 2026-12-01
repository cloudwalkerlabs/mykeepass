//! Lossless KDBX 3.1 / 4.0 / 4.1 in-memory database model and `<Binaries>`
//! attachment pool with SHA-256 deduplication and unreferenced-blob GC.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{Cipher, InnerStreamId, KdfConfig, sha256};
use crate::header::{Compression, FormatVersion, UnknownHeaderField};
use crate::variant_dict::VariantDictionary;

/// Standard KDBX entry string field key for the entry title.
pub const FIELD_TITLE: &str = "Title";
/// Standard KDBX entry string field key for the username.
pub const FIELD_USERNAME: &str = "UserName";
/// Standard KDBX entry string field key for the password.
pub const FIELD_PASSWORD: &str = "Password";
/// Standard KDBX entry string field key for the URL.
pub const FIELD_URL: &str = "URL";
/// Standard KDBX entry string field key for notes.
pub const FIELD_NOTES: &str = "Notes";

/// A child node inside an unrecognized XML element preserved losslessly.
#[derive(Clone)]
pub enum XmlNode {
    /// Nested XML element.
    Element(XmlElement),
    /// Plain text content.
    Text(String),
    /// CDATA section content.
    CData(String),
}

impl std::fmt::Debug for XmlNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Element(el) => f.debug_tuple("Element").field(el).finish(),
            Self::Text(t) => f.debug_tuple("Text").field(t).finish(),
            Self::CData(c) => f.debug_tuple("CData").field(c).finish(),
        }
    }
}

impl PartialEq for XmlNode {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Element(a), Self::Element(b)) => a == b,
            (Self::Text(a), Self::Text(b)) | (Self::CData(a), Self::CData(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for XmlNode {}

/// An unrecognized XML element preserved verbatim across load/save cycles.
///
/// If the element carries `Protected="True"`, its text content is decrypted
/// into `protected_value` (a [`SecretString`]) and re-encrypted on save so
/// the KDBX inner stream stays synchronized and secret memory is zeroized.
#[derive(Clone)]
pub struct XmlElement {
    /// XML tag name.
    pub name: String,
    /// XML attributes in document order.
    pub attributes: Vec<(String, String)>,
    /// Child nodes (for non-protected elements).
    pub children: Vec<XmlNode>,
    /// Decrypted secret value if the element carries `Protected="True"`.
    pub protected_value: Option<SecretString>,
}

impl std::fmt::Debug for XmlElement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XmlElement")
            .field("name", &self.name)
            .field("attributes", &self.attributes)
            .field("children", &self.children)
            .field(
                "protected_value",
                &self.protected_value.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl PartialEq for XmlElement {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.attributes == other.attributes
            && self.children == other.children
            && self
                .protected_value
                .as_ref()
                .map(ExposeSecret::expose_secret)
                == other
                    .protected_value
                    .as_ref()
                    .map(ExposeSecret::expose_secret)
    }
}

impl Eq for XmlElement {}

impl XmlElement {
    /// Returns `true` if the element carries a `Protected="True"` attribute.
    #[must_use]
    pub fn is_protected(&self) -> bool {
        self.attributes
            .iter()
            .any(|(k, v)| k == "Protected" && v.eq_ignore_ascii_case("true"))
    }
}

/// Cryptographic and container settings persisted in the KDBX headers.
#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    /// Target KDBX format version.
    pub version: FormatVersion,
    /// Outer payload cipher.
    pub cipher: Cipher,
    /// Payload compression.
    pub compression: Compression,
    /// Key derivation function configuration.
    pub kdf: KdfConfig,
    /// Preserved extra `KdfParameters` keys from loaded KDBX 4 files.
    pub kdf_parameters_raw: Option<VariantDictionary>,
    /// Inner protected-value stream cipher algorithm.
    pub inner_stream_id: InnerStreamId,
    /// Optional header comment bytes.
    pub comment: Option<Vec<u8>>,
    /// Optional KDBX 4 `PublicCustomData` dictionary.
    pub public_custom_data: Option<VariantDictionary>,
    /// Any unrecognized outer header fields preserved losslessly.
    pub unknown_outer_fields: Vec<UnknownHeaderField>,
    /// Any unrecognized inner header fields preserved losslessly.
    pub unknown_inner_fields: Vec<UnknownHeaderField>,
}

impl DatabaseConfig {
    /// Default configuration for newly created KDBX 4.1 databases
    /// (AES-256-CBC, Argon2id 64 MiB / 2 iterations / 4 lanes, `GZip`, `ChaCha20` inner stream).
    #[must_use]
    pub fn default_v4_1() -> Self {
        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        Self {
            version: FormatVersion::V4_1,
            cipher: Cipher::Aes256Cbc,
            compression: Compression::GZip,
            kdf: KdfConfig::default_argon2id(salt),
            kdf_parameters_raw: None,
            inner_stream_id: InnerStreamId::ChaCha20,
            comment: None,
            public_custom_data: None,
            unknown_outer_fields: Vec::new(),
            unknown_inner_fields: Vec::new(),
        }
    }

    /// Fast KDBX 4.1 configuration using lightweight Argon2id parameters for tests.
    #[must_use]
    pub fn fast_test_v4_1() -> Self {
        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        Self {
            version: FormatVersion::V4_1,
            cipher: Cipher::Aes256Cbc,
            compression: Compression::GZip,
            kdf: KdfConfig::fast_test_argon2id(salt),
            kdf_parameters_raw: None,
            inner_stream_id: InnerStreamId::ChaCha20,
            comment: None,
            public_custom_data: None,
            unknown_outer_fields: Vec::new(),
            unknown_inner_fields: Vec::new(),
        }
    }
}

/// Complete lossless representation of a decrypted KDBX database.
#[derive(Debug, Clone)]
pub struct Database {
    /// Header and cryptographic configuration.
    pub config: DatabaseConfig,
    /// `<Meta>` metadata section.
    pub meta: Meta,
    /// `<Root><Group>` root group tree.
    pub root: Group,
    /// `<Root><DeletedObjects>` tombstone list.
    pub deleted_objects: Vec<DeletedObject>,
    /// Binary attachment pool (`<Binaries>` in KDBX 3.1 / Inner Header in KDBX 4).
    pub binaries: BinaryPool,
    /// Any unrecognized elements inside `<Root>`.
    pub root_unknown_elements: Vec<XmlElement>,
    /// Any unrecognized top-level elements inside `<KeePassFile>`.
    pub file_unknown_elements: Vec<XmlElement>,
}

impl Database {
    /// Creates a new empty KDBX 4.1 database with default cryptographic settings.
    #[must_use]
    pub fn new(database_name: impl Into<String>) -> Self {
        Self::with_config(database_name, DatabaseConfig::default_v4_1())
    }

    /// Creates a new empty database with an explicit [`DatabaseConfig`].
    #[must_use]
    pub fn with_config(database_name: impl Into<String>, config: DatabaseConfig) -> Self {
        let now = Utc::now();
        let name = database_name.into();
        let mut root = Group::new(if name.is_empty() { "Root" } else { &name });
        root.icon_id = 48; // Standard folder icon in KeePass
        root.is_expanded = true;

        let mut meta = Meta::new(now);
        meta.database_name = name;
        meta.database_name_changed = Some(now);

        Self {
            config,
            meta,
            root,
            deleted_objects: Vec::new(),
            binaries: BinaryPool::new(),
            root_unknown_elements: Vec::new(),
            file_unknown_elements: Vec::new(),
        }
    }

    /// Safely upgrades a KDBX 3.1 or 4.0 database to KDBX 4.1 with Argon2id and
    /// `ChaCha20` inner stream while preserving all entries, groups, history,
    /// custom data, attachments, custom icons, and unrecognized XML elements.
    pub fn upgrade_to_v4_1(&mut self) {
        self.config.version = FormatVersion::V4_1;
        self.config.inner_stream_id = InnerStreamId::ChaCha20;
        if matches!(self.config.kdf, KdfConfig::Aes { .. }) {
            let mut salt = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            self.config.kdf = KdfConfig::default_argon2id(salt);
            self.config.kdf_parameters_raw = None;
        }
    }

    /// Deduplicates identical binary blobs by SHA-256 and garbage-collects any
    /// blobs no longer referenced by any active entry or entry history snapshot.
    ///
    /// Returns the number of blobs removed.
    pub fn gc_and_deduplicate_binaries(&mut self) -> usize {
        self.binaries.gc_and_deduplicate(&mut self.root)
    }

    /// Finds an entry anywhere in the group tree by UUID.
    #[must_use]
    pub fn find_entry(&self, uuid: Uuid) -> Option<&Entry> {
        self.root.find_entry(uuid)
    }

    /// Finds an entry mutably anywhere in the group tree by UUID.
    #[must_use]
    pub fn find_entry_mut(&mut self, uuid: Uuid) -> Option<&mut Entry> {
        self.root.find_entry_mut(uuid)
    }

    /// Finds a group anywhere in the group tree by UUID (including the root group).
    #[must_use]
    pub fn find_group(&self, uuid: Uuid) -> Option<&Group> {
        self.root.find_group(uuid)
    }

    /// Finds a group mutably anywhere in the group tree by UUID (including the root group).
    #[must_use]
    pub fn find_group_mut(&mut self, uuid: Uuid) -> Option<&mut Group> {
        self.root.find_group_mut(uuid)
    }
}

/// `<Meta>` database metadata section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// Application that last wrote the database (e.g. `MyKeePass` or `KeePassXC`).
    pub generator: String,
    /// Database display name.
    pub database_name: String,
    /// Timestamp when `database_name` was last changed.
    pub database_name_changed: Option<DateTime<Utc>>,
    /// Database description.
    pub database_description: String,
    /// Timestamp when `database_description` was last changed.
    pub database_description_changed: Option<DateTime<Utc>>,
    /// Default username for new entries.
    pub default_user_name: String,
    /// Timestamp when `default_user_name` was last changed.
    pub default_user_name_changed: Option<DateTime<Utc>>,
    /// Maintenance history retention period in days.
    pub maintenance_history_days: u32,
    /// Optional hex database accent color.
    pub color: String,
    /// Timestamp when master key was last changed.
    pub master_key_changed: Option<DateTime<Utc>>,
    /// Recommended master key change interval in days (`-1` = disabled).
    pub master_key_change_rec: i64,
    /// Forced master key change interval in days (`-1` = disabled).
    pub master_key_change_force: i64,
    /// Whether a one-time master key change is forced.
    pub master_key_change_force_once: Option<bool>,
    /// Memory protection flags for standard entry fields.
    pub memory_protection: MemoryProtection,
    /// Embedded custom icon images.
    pub custom_icons: Vec<CustomIcon>,
    /// Whether deleting items moves them into the recycle bin.
    pub recycle_bin_enabled: bool,
    /// UUID of the recycle bin group (`Uuid::nil()` if not yet created).
    pub recycle_bin_uuid: Uuid,
    /// Timestamp when recycle bin settings were last changed.
    pub recycle_bin_changed: Option<DateTime<Utc>>,
    /// UUID of the entry templates group (`Uuid::nil()` if unset).
    pub entry_templates_group: Uuid,
    /// Timestamp when entry templates group was last changed.
    pub entry_templates_group_changed: Option<DateTime<Utc>>,
    /// Maximum history items retained per entry (`-1` = unlimited).
    pub history_max_items: i32,
    /// Maximum history size in bytes per entry (`-1` = unlimited).
    pub history_max_size: i64,
    /// UUID of the last selected group.
    pub last_selected_group: Uuid,
    /// UUID of the last top visible group.
    pub last_top_visible_group: Uuid,
    /// KDBX 4.1 settings modification timestamp.
    pub settings_changed: Option<DateTime<Utc>>,
    /// `<CustomData>` key-value items on `<Meta>`.
    pub custom_data: CustomData,
    /// Any unrecognized XML elements inside `<Meta>` preserved losslessly.
    pub unknown_elements: Vec<XmlElement>,
}

impl Meta {
    /// Creates a new `<Meta>` block with standard KeePassXC-compatible defaults.
    #[must_use]
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            generator: "MyKeePass".into(),
            database_name: String::new(),
            database_name_changed: Some(now),
            database_description: String::new(),
            database_description_changed: Some(now),
            default_user_name: String::new(),
            default_user_name_changed: Some(now),
            maintenance_history_days: 365,
            color: String::new(),
            master_key_changed: Some(now),
            master_key_change_rec: -1,
            master_key_change_force: -1,
            master_key_change_force_once: None,
            memory_protection: MemoryProtection::default(),
            custom_icons: Vec::new(),
            recycle_bin_enabled: true,
            recycle_bin_uuid: Uuid::nil(),
            recycle_bin_changed: Some(now),
            entry_templates_group: Uuid::nil(),
            entry_templates_group_changed: Some(now),
            history_max_items: 10,
            history_max_size: 6 * 1024 * 1024,
            last_selected_group: Uuid::nil(),
            last_top_visible_group: Uuid::nil(),
            settings_changed: Some(now),
            custom_data: CustomData::default(),
            unknown_elements: Vec::new(),
        }
    }
}

/// `<MemoryProtection>` flags inside `<Meta>`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryProtection {
    /// Protect `Title` in memory.
    pub protect_title: bool,
    /// Protect `UserName` in memory.
    pub protect_user_name: bool,
    /// Protect `Password` in memory.
    pub protect_password: bool,
    /// Protect `URL` in memory.
    pub protect_url: bool,
    /// Protect `Notes` in memory.
    pub protect_notes: bool,
    /// Any unrecognized XML elements inside `<MemoryProtection>`.
    pub unknown_elements: Vec<XmlElement>,
}

impl Default for MemoryProtection {
    fn default() -> Self {
        Self {
            protect_title: false,
            protect_user_name: false,
            protect_password: true,
            protect_url: false,
            protect_notes: false,
            unknown_elements: Vec::new(),
        }
    }
}

/// An embedded custom icon inside `<Meta><CustomIcons>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomIcon {
    /// Icon UUID referenced by groups or entries.
    pub uuid: Uuid,
    /// Raw image bytes (typically PNG).
    pub data: Vec<u8>,
    /// Optional KDBX 4.1 icon display name.
    pub name: Option<String>,
    /// Optional KDBX 4.1 last modification timestamp.
    pub last_modification_time: Option<DateTime<Utc>>,
    /// Any unrecognized XML elements inside `<Icon>`.
    pub unknown_elements: Vec<XmlElement>,
}

/// Ordered `<CustomData>` container (used on `<Meta>`, `<Group>`, and `<Entry>`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomData {
    /// Key-value items in document order.
    pub items: Vec<CustomDataItem>,
    /// Any unrecognized XML elements inside `<CustomData>`.
    pub unknown_elements: Vec<XmlElement>,
}

impl CustomData {
    /// Returns `true` if there are no items and no unknown elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty() && self.unknown_elements.is_empty()
    }

    /// Looks up the string value for `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.items
            .iter()
            .find(|item| item.key == key)
            .map(|item| item.value.as_str())
    }

    /// Sets or updates `key` with `value` and current UTC timestamp.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        let now = Some(Utc::now());
        if let Some(item) = self.items.iter_mut().find(|i| i.key == key) {
            item.value = value;
            item.last_modification_time = now;
        } else {
            self.items.push(CustomDataItem {
                key,
                value,
                last_modification_time: now,
                unknown_elements: Vec::new(),
            });
        }
    }

    /// Removes `key` if present and returns its previous value.
    pub fn remove(&mut self, key: &str) -> Option<String> {
        let idx = self.items.iter().position(|i| i.key == key)?;
        Some(self.items.remove(idx).value)
    }
}

/// A single `<Item>` inside `<CustomData>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomDataItem {
    /// Item key (e.g. `KeePassXC-Browser Settings`).
    pub key: String,
    /// Item value.
    pub value: String,
    /// Optional KDBX 4.1 last modification timestamp.
    pub last_modification_time: Option<DateTime<Utc>>,
    /// Any unrecognized XML elements inside `<Item>`.
    pub unknown_elements: Vec<XmlElement>,
}

/// `<Times>` block shared by `<Group>` and `<Entry>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Times {
    /// Creation timestamp.
    pub creation_time: Option<DateTime<Utc>>,
    /// Last modification timestamp.
    pub last_modification_time: Option<DateTime<Utc>>,
    /// Last access timestamp.
    pub last_access_time: Option<DateTime<Utc>>,
    /// Expiry timestamp.
    pub expiry_time: Option<DateTime<Utc>>,
    /// Whether expiry is enforced.
    pub expires: bool,
    /// Access/usage counter.
    pub usage_count: u64,
    /// Last parent-group move timestamp.
    pub location_changed: Option<DateTime<Utc>>,
    /// Any unrecognized XML elements inside `<Times>`.
    pub unknown_elements: Vec<XmlElement>,
}

impl Times {
    /// Creates a new `<Times>` block stamped with `now`.
    #[must_use]
    pub const fn now_at(now: DateTime<Utc>) -> Self {
        Self {
            creation_time: Some(now),
            last_modification_time: Some(now),
            last_access_time: Some(now),
            expiry_time: Some(now),
            expires: false,
            usage_count: 0,
            location_changed: Some(now),
            unknown_elements: Vec::new(),
        }
    }

    /// Updates `last_modification_time` and `last_access_time` to `now`.
    pub const fn touch_modified(&mut self, now: DateTime<Utc>) {
        self.last_modification_time = Some(now);
        self.last_access_time = Some(now);
    }

    /// Updates `location_changed` and `last_modification_time` to `now`.
    pub const fn touch_moved(&mut self, now: DateTime<Utc>) {
        self.location_changed = Some(now);
        self.last_modification_time = Some(now);
    }
}

impl Default for Times {
    fn default() -> Self {
        Self::now_at(Utc::now())
    }
}

/// A KDBX `<Group>` node containing entries and nested subgroups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Group UUID.
    pub uuid: Uuid,
    /// Display name.
    pub name: String,
    /// Group notes.
    pub notes: String,
    /// Standard icon ID.
    pub icon_id: u32,
    /// Optional custom icon UUID.
    pub custom_icon_uuid: Option<Uuid>,
    /// Timestamps.
    pub times: Times,
    /// Whether expanded in the UI tree.
    pub is_expanded: bool,
    /// Default auto-type keystroke sequence.
    pub default_auto_type_sequence: String,
    /// Tri-state auto-type enable flag (`None` = inherit).
    pub enable_auto_type: Option<bool>,
    /// Tri-state search enable flag (`None` = inherit).
    pub enable_searching: Option<bool>,
    /// Last top visible entry UUID.
    pub last_top_visible_entry: Uuid,
    /// Optional KDBX 4.1 tags string.
    pub tags: Option<String>,
    /// Optional KDBX 4.1 previous parent group UUID.
    pub previous_parent_group: Option<Uuid>,
    /// `<CustomData>` on the group (e.g. `KeePassXC-Browser Settings` on root group).
    pub custom_data: CustomData,
    /// Direct child entries.
    pub entries: Vec<Entry>,
    /// Direct child subgroups.
    pub groups: Vec<Group>,
    /// Any unrecognized XML elements inside `<Group>`.
    pub unknown_elements: Vec<XmlElement>,
}

impl Group {
    /// Creates a new group with a random v4 UUID and current UTC timestamps.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            uuid: Uuid::new_v4(),
            name: name.into(),
            notes: String::new(),
            icon_id: 48,
            custom_icon_uuid: None,
            times: Times::default(),
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            last_top_visible_entry: Uuid::nil(),
            tags: None,
            previous_parent_group: None,
            custom_data: CustomData::default(),
            entries: Vec::new(),
            groups: Vec::new(),
            unknown_elements: Vec::new(),
        }
    }

    /// Recursively searches for an entry by UUID.
    #[must_use]
    pub fn find_entry(&self, uuid: Uuid) -> Option<&Entry> {
        if let Some(entry) = self.entries.iter().find(|e| e.uuid == uuid) {
            return Some(entry);
        }
        for sub in &self.groups {
            if let Some(found) = sub.find_entry(uuid) {
                return Some(found);
            }
        }
        None
    }

    /// Recursively searches mutably for an entry by UUID.
    #[must_use]
    pub fn find_entry_mut(&mut self, uuid: Uuid) -> Option<&mut Entry> {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.uuid == uuid) {
            return Some(entry);
        }
        for sub in &mut self.groups {
            if let Some(found) = sub.find_entry_mut(uuid) {
                return Some(found);
            }
        }
        None
    }

    /// Recursively searches for a group by UUID (including `self`).
    #[must_use]
    pub fn find_group(&self, uuid: Uuid) -> Option<&Group> {
        if self.uuid == uuid {
            return Some(self);
        }
        for sub in &self.groups {
            if let Some(found) = sub.find_group(uuid) {
                return Some(found);
            }
        }
        None
    }

    /// Recursively searches mutably for a group by UUID (including `self`).
    #[must_use]
    pub fn find_group_mut(&mut self, uuid: Uuid) -> Option<&mut Group> {
        if self.uuid == uuid {
            return Some(self);
        }
        for sub in &mut self.groups {
            if let Some(found) = sub.find_group_mut(uuid) {
                return Some(found);
            }
        }
        None
    }
}

/// Plaintext or memory-protected string field value inside an `<Entry>`.
#[derive(Clone)]
pub enum EntryValue {
    /// XML-unprotected string, still wiped in memory. Imported password or
    /// private-key fields may lack the XML protection flag; memory hygiene must
    /// not depend on that flag. Serialization preserves its original value.
    Plain(Zeroizing<String>),
    /// Protected secret string (encrypted with inner stream cipher in KDBX,
    /// zeroized on drop and redacted in `Debug`).
    Protected(SecretString),
}

impl std::fmt::Debug for EntryValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("Plain([REDACTED])"),
            Self::Protected(_) => f.write_str("Protected([REDACTED])"),
        }
    }
}

impl PartialEq for EntryValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Plain(a), Self::Plain(b)) => a == b,
            (Self::Protected(a), Self::Protected(b)) => a.expose_secret() == b.expose_secret(),
            _ => false,
        }
    }
}

impl Eq for EntryValue {}

impl EntryValue {
    /// Returns the string slice, exposing secret material if protected.
    #[must_use]
    pub fn expose(&self) -> &str {
        match self {
            Self::Plain(s) => s.as_str(),
            Self::Protected(s) => s.expose_secret(),
        }
    }

    /// Returns `true` if this value is marked `Protected="True"`.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        matches!(self, Self::Protected(_))
    }
}

/// A single `<String><Key>...</Key><Value ...>...</Value></String>` entry field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryString {
    /// Field name (standard or custom, including `KPEX_PASSKEY_*`).
    pub key: String,
    /// Field value (plain or protected).
    pub value: EntryValue,
    /// Extra XML attributes on `<Value>` other than `Protected`, preserved losslessly.
    pub extra_attributes: Vec<(String, String)>,
}

/// Reference from an `<Entry>` to an attachment in [`BinaryPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryRef {
    /// Attachment file name (`<Key>`).
    pub key: String,
    /// Index into [`BinaryPool`] (`<Value Ref="...">`).
    pub ref_id: usize,
}

/// `<AutoType>` configuration on an `<Entry>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoType {
    /// Whether auto-type is enabled.
    pub enabled: bool,
    /// Data transfer obfuscation mode (`0` = none, `1` = two-channel).
    pub data_transfer_obfuscation: u32,
    /// Optional custom default sequence.
    pub default_sequence: Option<String>,
    /// Window/sequence associations.
    pub associations: Vec<AutoTypeAssociation>,
    /// Any unrecognized XML elements inside `<AutoType>`.
    pub unknown_elements: Vec<XmlElement>,
}

impl Default for AutoType {
    fn default() -> Self {
        Self {
            enabled: true,
            data_transfer_obfuscation: 0,
            default_sequence: None,
            associations: Vec::new(),
            unknown_elements: Vec::new(),
        }
    }
}

/// A window association inside `<AutoType>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoTypeAssociation {
    /// Target window title pattern.
    pub window: String,
    /// Keystroke sequence override.
    pub keystroke_sequence: String,
    /// Any unrecognized XML elements inside `<Association>`.
    pub unknown_elements: Vec<XmlElement>,
}

/// A KDBX `<Entry>` record (used for both active entries and `<History>` snapshots).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Entry UUID.
    pub uuid: Uuid,
    /// Standard icon ID.
    pub icon_id: u32,
    /// Optional custom icon UUID.
    pub custom_icon_uuid: Option<Uuid>,
    /// Optional foreground hex color.
    pub foreground_color: String,
    /// Optional background hex color.
    pub background_color: String,
    /// Optional override URL.
    pub override_url: String,
    /// Tags string (comma or semicolon separated per `KeePass` conventions).
    pub tags: String,
    /// Optional KDBX 4.1 previous parent group UUID.
    pub previous_parent_group: Option<Uuid>,
    /// Optional KDBX 4.1 password quality check flag.
    pub quality_check: Option<bool>,
    /// Timestamps.
    pub times: Times,
    /// Ordered `<String>` fields (standard + custom + `KPEX_PASSKEY_*`).
    pub strings: Vec<EntryString>,
    /// `<Binary>` attachment references.
    pub binaries: Vec<BinaryRef>,
    /// Optional `<AutoType>` section.
    pub auto_type: Option<AutoType>,
    /// `<CustomData>` key-value items on the entry.
    pub custom_data: CustomData,
    /// `<History>` previous snapshots of this entry.
    pub history: Vec<Entry>,
    /// Any unrecognized XML elements inside `<Entry>`.
    pub unknown_elements: Vec<XmlElement>,
}

impl Entry {
    /// Creates a new entry with a fresh UUID and default timestamps.
    #[must_use]
    pub fn new() -> Self {
        Self {
            uuid: Uuid::new_v4(),
            icon_id: 0,
            custom_icon_uuid: None,
            foreground_color: String::new(),
            background_color: String::new(),
            override_url: String::new(),
            tags: String::new(),
            previous_parent_group: None,
            quality_check: None,
            times: Times::default(),
            strings: Vec::new(),
            binaries: Vec::new(),
            auto_type: Some(AutoType::default()),
            custom_data: CustomData::default(),
            history: Vec::new(),
            unknown_elements: Vec::new(),
        }
    }

    /// Returns the string value of `key` if present.
    #[must_use]
    pub fn get_field(&self, key: &str) -> Option<&EntryValue> {
        self.strings.iter().find(|s| s.key == key).map(|s| &s.value)
    }

    /// Returns the plaintext `Title` field if present.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.get_field(FIELD_TITLE).map(EntryValue::expose)
    }

    /// Returns the `UserName` field if present.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.get_field(FIELD_USERNAME).map(EntryValue::expose)
    }

    /// Returns the `Password` field value if present.
    #[must_use]
    pub fn password(&self) -> Option<&str> {
        self.get_field(FIELD_PASSWORD).map(EntryValue::expose)
    }

    /// Returns the `URL` field if present.
    #[must_use]
    pub fn url(&self) -> Option<&str> {
        self.get_field(FIELD_URL).map(EntryValue::expose)
    }

    /// Returns the `Notes` field if present.
    #[must_use]
    pub fn notes(&self) -> Option<&str> {
        self.get_field(FIELD_NOTES).map(EntryValue::expose)
    }

    /// Inserts or replaces a string field while preserving field ordering.
    pub fn set_field(&mut self, key: impl Into<String>, value: EntryValue) {
        let key = key.into();
        if let Some(existing) = self.strings.iter_mut().find(|s| s.key == key) {
            existing.value = value;
        } else {
            self.strings.push(EntryString {
                key,
                value,
                extra_attributes: Vec::new(),
            });
        }
    }

    /// Convenience helper for setting a plaintext field.
    pub fn set_plain_field(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.set_field(key, EntryValue::Plain(Zeroizing::new(value.into())));
    }

    /// Convenience helper for setting a protected (`Protected="True"`) field.
    pub fn set_protected_field(&mut self, key: impl Into<String>, value: impl Into<SecretString>) {
        self.set_field(key, EntryValue::Protected(value.into()));
    }

    /// Removes a string field by key.
    pub fn remove_field(&mut self, key: &str) -> Option<EntryString> {
        let idx = self.strings.iter().position(|s| s.key == key)?;
        Some(self.strings.remove(idx))
    }

    /// Returns `true` if this entry contains any `KPEX_PASSKEY_*` attributes.
    #[must_use]
    pub fn has_passkey(&self) -> bool {
        self.strings
            .iter()
            .any(|s| s.key.starts_with("KPEX_PASSKEY_"))
    }

    /// Creates a history snapshot of the current entry (without nested history).
    #[must_use]
    pub fn to_history_snapshot(&self) -> Self {
        let mut snap = self.clone();
        snap.history.clear();
        snap
    }

    /// Pushes a history snapshot of the entry's current state and trims history
    /// according to `max_items` and `max_size` (`< 0` means unlimited).
    pub fn push_history_snapshot(&mut self, max_items: i32, max_size: i64) {
        let snapshot = self.to_history_snapshot();
        self.history.push(snapshot);
        self.trim_history(max_items, max_size);
    }

    /// Trims oldest history entries to satisfy `max_items` and `max_size`.
    pub fn trim_history(&mut self, max_items: i32, max_size: i64) {
        if let Ok(limit) = usize::try_from(max_items) {
            while self.history.len() > limit {
                self.history.remove(0);
            }
        }
        if let Ok(limit_bytes) = usize::try_from(max_size) {
            while self.history_approx_bytes() > limit_bytes && !self.history.is_empty() {
                self.history.remove(0);
            }
        }
    }

    fn history_approx_bytes(&self) -> usize {
        self.history
            .iter()
            .map(|h| {
                h.strings
                    .iter()
                    .map(|s| s.key.len() + s.value.expose().len())
                    .sum::<usize>()
                    + h.tags.len()
                    + h.override_url.len()
                    + 128
            })
            .sum()
    }
}

impl Default for Entry {
    fn default() -> Self {
        Self::new()
    }
}

/// A `<DeletedObject>` tombstone inside `<Root><DeletedObjects>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedObject {
    /// UUID of the permanently deleted group, entry, or custom icon.
    pub uuid: Uuid,
    /// UTC timestamp of deletion.
    pub deletion_time: DateTime<Utc>,
    /// Any unrecognized XML elements inside `<DeletedObject>`.
    pub unknown_elements: Vec<XmlElement>,
}

/// A single binary attachment stored in [`BinaryPool`].
#[derive(Clone)]
pub struct BinaryAttachment {
    /// Whether memory-protection flag (`0x01`) is set in KDBX 4 inner header.
    pub protected: bool,
    /// Raw attachment payload bytes (zeroized on drop).
    pub data: Zeroizing<Vec<u8>>,
    /// Cached SHA-256 digest of `data` for deduplication.
    pub sha256: [u8; 32],
}

impl std::fmt::Debug for BinaryAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BinaryAttachment")
            .field("protected", &self.protected)
            .field("len", &self.data.len())
            .field("sha256", &hex::encode(self.sha256))
            .finish()
    }
}

impl PartialEq for BinaryAttachment {
    fn eq(&self, other: &Self) -> bool {
        self.protected == other.protected
            && self.sha256 == other.sha256
            && *self.data == *other.data
    }
}

impl Eq for BinaryAttachment {}

impl BinaryAttachment {
    /// Constructs a new attachment and computes its SHA-256 digest.
    #[must_use]
    pub fn new(data: Vec<u8>, protected: bool) -> Self {
        let digest = sha256(&data);
        Self {
            protected,
            data: Zeroizing::new(data),
            sha256: digest,
        }
    }
}

/// Binary attachment pool supporting SHA-256 deduplication and unreferenced-blob GC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinaryPool {
    items: Vec<BinaryAttachment>,
}

impl BinaryPool {
    /// Creates an empty binary attachment pool.
    #[must_use]
    pub const fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Returns the number of stored blobs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` if no blobs are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns all blobs in index order (`0..len()`).
    #[must_use]
    pub fn as_slice(&self) -> &[BinaryAttachment] {
        &self.items
    }

    /// Retrieves a blob by its `Ref` ID.
    #[must_use]
    pub fn get(&self, ref_id: usize) -> Option<&BinaryAttachment> {
        self.items.get(ref_id)
    }

    /// Pushes a blob verbatim at the next index without deduplicating
    /// (used while parsing existing KDBX files so original `Ref` IDs match 1:1).
    pub fn push_raw(&mut self, data: Vec<u8>, protected: bool) -> usize {
        let id = self.items.len();
        self.items.push(BinaryAttachment::new(data, protected));
        id
    }

    /// Inserts a blob with SHA-256 deduplication and returns its `Ref` ID.
    ///
    /// If an identical blob already exists in the pool, returns its existing ID
    /// (upgrading `protected` if either copy requests memory protection).
    pub fn add(&mut self, data: Vec<u8>, protected: bool) -> usize {
        let data = Zeroizing::new(data);
        let digest = sha256(&data);
        if let Some((idx, existing)) = self
            .items
            .iter_mut()
            .enumerate()
            .find(|(_, item)| item.sha256 == digest && *item.data == *data)
        {
            existing.protected |= protected;
            return idx;
        }
        let id = self.items.len();
        self.items.push(BinaryAttachment {
            protected,
            data,
            sha256: digest,
        });
        id
    }

    /// Garbage-collects unreferenced blobs and deduplicates identical referenced
    /// blobs by SHA-256, compacting IDs to `0..N` and remapping all `BinaryRef`s
    /// across active entries and history snapshots.
    ///
    /// Returns the number of blobs removed from the pool.
    pub fn gc_and_deduplicate(&mut self, root: &mut Group) -> usize {
        let mut referenced = BTreeSet::new();
        collect_group_binary_refs(root, &mut referenced);

        let before = self.items.len();
        let mut new_items: Vec<BinaryAttachment> = Vec::new();
        let mut hash_to_new_id: HashMap<[u8; 32], usize> = HashMap::new();
        let mut old_to_new: HashMap<usize, usize> = HashMap::new();

        for old_id in referenced {
            let Some(item) = self.items.get(old_id) else {
                continue;
            };
            if let Some(&existing_new_id) = hash_to_new_id.get(&item.sha256)
                && *new_items[existing_new_id].data == *item.data
            {
                new_items[existing_new_id].protected |= item.protected;
                old_to_new.insert(old_id, existing_new_id);
            } else {
                let new_id = new_items.len();
                hash_to_new_id.insert(item.sha256, new_id);
                new_items.push(item.clone());
                old_to_new.insert(old_id, new_id);
            }
        }

        remap_group_binary_refs(root, &old_to_new);
        self.items = new_items;
        before.saturating_sub(self.items.len())
    }
}

fn collect_group_binary_refs(group: &Group, out: &mut BTreeSet<usize>) {
    for entry in &group.entries {
        collect_entry_binary_refs(entry, out);
    }
    for sub in &group.groups {
        collect_group_binary_refs(sub, out);
    }
}

fn collect_entry_binary_refs(entry: &Entry, out: &mut BTreeSet<usize>) {
    for bin in &entry.binaries {
        out.insert(bin.ref_id);
    }
    for hist in &entry.history {
        collect_entry_binary_refs(hist, out);
    }
}

fn remap_group_binary_refs(group: &mut Group, map: &HashMap<usize, usize>) {
    for entry in &mut group.entries {
        remap_entry_binary_refs(entry, map);
    }
    for sub in &mut group.groups {
        remap_group_binary_refs(sub, map);
    }
}

fn remap_entry_binary_refs(entry: &mut Entry, map: &HashMap<usize, usize>) {
    for bin in &mut entry.binaries {
        if let Some(&new_id) = map.get(&bin.ref_id) {
            bin.ref_id = new_id;
        }
    }
    for hist in &mut entry.history {
        remap_entry_binary_refs(hist, map);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_pool_deduplicates_and_gcs_unreferenced_blobs() {
        let mut db = Database::with_config("Test", DatabaseConfig::fast_test_v4_1());
        let id0 = db.binaries.push_raw(b"orphan blob".to_vec(), false);
        let id1 = db.binaries.push_raw(b"shared pdf content".to_vec(), false);
        let id2 = db.binaries.push_raw(b"shared pdf content".to_vec(), true);
        let id3 = db.binaries.push_raw(b"history only blob".to_vec(), false);
        assert_eq!((id0, id1, id2, id3), (0, 1, 2, 3));

        let mut hist = Entry::new();
        hist.binaries.push(BinaryRef {
            key: "old.txt".into(),
            ref_id: id3,
        });

        let mut e1 = Entry::new();
        e1.binaries.push(BinaryRef {
            key: "a.pdf".into(),
            ref_id: id1,
        });
        e1.history.push(hist);

        let mut e2 = Entry::new();
        e2.binaries.push(BinaryRef {
            key: "b.pdf".into(),
            ref_id: id2,
        });

        db.root.entries.push(e1);
        db.root.entries.push(e2);

        let removed = db.gc_and_deduplicate_binaries();
        assert_eq!(removed, 2); // orphan (id0) + duplicate (id2)
        assert_eq!(db.binaries.len(), 2);

        let new_a = db.root.entries[0].binaries[0].ref_id;
        let new_b = db.root.entries[1].binaries[0].ref_id;
        let new_hist = db.root.entries[0].history[0].binaries[0].ref_id;
        assert_eq!(new_a, new_b);
        assert_ne!(new_a, new_hist);
        assert!(db.binaries.get(new_a).is_some_and(|b| b.protected));
        assert_eq!(
            db.binaries.get(new_hist).map(|b| b.data.as_slice()),
            Some(b"history only blob".as_slice())
        );
    }
}
