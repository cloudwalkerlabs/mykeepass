//! Lossless `quick-xml` parser and serializer for KDBX 3.1 / 4.0 / 4.1 XML payloads.
//!
//! Guarantees:
//! - Protected values (`<Value Protected="True">`) are decrypted/encrypted in
//!   exact XML document order using the KDBX inner stream cipher.
//! - Both KDBX 4 base64-encoded 64-bit timestamps and KDBX 3.1 ISO-8601
//!   timestamps are parsed seamlessly.
//! - KDBX 3.1 `<Meta><Binaries>` attachments (including `Compressed="True"`)
//!   are extracted into [`BinaryPool`].
//! - Unrecognized XML elements and attributes on any container are preserved
//!   verbatim across round-trips.

use std::collections::BTreeMap;
use std::io::Cursor;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use jiff::{SignedDuration, civil::DateTime, fmt::temporal::Pieces};
use quick_xml::events::{BytesCData, BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::VaultTime;
use crate::crypto::InnerStreamCipher;
use crate::error::KdbxError;
use crate::header::FormatVersion;
use crate::model::{
    AutoType, AutoTypeAssociation, BinaryPool, BinaryRef, CustomData, CustomDataItem, CustomIcon,
    DeletedObject, Entry, EntryString, EntryValue, Group, MemoryProtection, Meta, Times,
    XmlElement, XmlNode,
};

/// Seconds between `0001-01-01T00:00:00Z` (KeePass/.NET epoch) and
/// `1970-01-01T00:00:00Z` (Unix epoch).
const KEEPASS_UNIX_EPOCH_OFFSET_SECS: i64 = 62_135_596_800;

/// Parsed XML document components before assembly into [`crate::Database`].
pub struct ParsedXmlDocument {
    /// `<Meta>` metadata.
    pub meta: Meta,
    /// `<Root><Group>` tree.
    pub root: Group,
    /// `<Root><DeletedObjects>` tombstones.
    pub deleted_objects: Vec<DeletedObject>,
    /// Binary blobs extracted from KDBX 3.1 `<Meta><Binaries>` (empty for KDBX 4).
    pub v3_binaries: BTreeMap<usize, (Vec<u8>, bool)>,
    /// Unrecognized elements inside `<Root>`.
    pub root_unknown_elements: Vec<XmlElement>,
    /// Unrecognized top-level elements inside `<KeePassFile>`.
    pub file_unknown_elements: Vec<XmlElement>,
}

const MAX_XML_DEPTH: usize = 128;
const MAX_XML_EVENTS: usize = 4_000_000;

pub(crate) fn validate_xml_shape(xml: &[u8]) -> Result<(), KdbxError> {
    let mut reader = Reader::from_reader(xml);
    let mut depth: usize = 0;
    for _ in 0..MAX_XML_EVENTS {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(_) => depth += 1,
            Event::End(_) => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| KdbxError::Xml("unexpected end tag".into()))?;
            }
            Event::Empty(_) if depth == MAX_XML_DEPTH => {
                return Err(KdbxError::ResourceLimit("XML nesting"));
            }
            Event::Eof => return Ok(()),
            _ => {}
        }
        if depth > MAX_XML_DEPTH {
            return Err(KdbxError::ResourceLimit("XML nesting"));
        }
    }
    Err(KdbxError::ResourceLimit("XML event count"))
}

/// Parses a KDBX XML payload while decrypting `Protected="True"` values in
/// exact document order using `inner_stream`.
///
/// # Errors
/// Returns [`KdbxError::Xml`] if the XML is malformed or missing `<KeePassFile>` / `<Root>`.
pub fn parse_xml(
    xml_bytes: &[u8],
    inner_stream: &mut InnerStreamCipher,
) -> Result<ParsedXmlDocument, KdbxError> {
    let mut remaining_expansion = crate::MAX_EXPANDED_BYTES
        .checked_sub(xml_bytes.len())
        .ok_or(KdbxError::ResourceLimit("KDBX XML size"))?;
    let trimmed = xml_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(xml_bytes);
    validate_xml_shape(trimmed)?;
    let mut reader = Reader::from_reader(trimmed);
    reader.config_mut().trim_text(false);

    let root_el = parse_root_element(&mut reader, inner_stream)?;
    if root_el.name != "KeePassFile" {
        return Err(KdbxError::Xml(format!(
            "expected <KeePassFile> root element, found <{}>",
            root_el.name
        )));
    }

    let mut meta: Option<Meta> = None;
    let mut v3_binaries: BTreeMap<usize, (Vec<u8>, bool)> = BTreeMap::new();
    let mut root_group: Option<Group> = None;
    let mut deleted_objects: Vec<DeletedObject> = Vec::new();
    let mut root_unknown_elements: Vec<XmlElement> = Vec::new();
    let mut file_unknown_elements: Vec<XmlElement> = Vec::new();

    for node in root_el.children {
        let XmlNode::Element(el) = node else {
            continue;
        };
        match el.name.as_str() {
            "Meta" => {
                if meta.is_some() {
                    return Err(KdbxError::Xml("duplicate <Meta> element".into()));
                }
                let (parsed_meta, parsed_bins) = decode_meta(el, &mut remaining_expansion)?;
                meta = Some(parsed_meta);
                v3_binaries = parsed_bins;
            }
            "Root" => {
                let (group, deleted, unknown) = decode_root(el)?;
                root_group = Some(group);
                deleted_objects = deleted;
                root_unknown_elements = unknown;
            }
            _ => file_unknown_elements.push(el),
        }
    }

    let meta = meta.unwrap_or_else(|| Meta::new(VaultTime::now()));
    let root = root_group.ok_or_else(|| KdbxError::Xml("missing <Root><Group> element".into()))?;

    Ok(ParsedXmlDocument {
        meta,
        root,
        deleted_objects,
        v3_binaries,
        root_unknown_elements,
        file_unknown_elements,
    })
}

/// Parses the XML stream into a generic [`XmlElement`] tree while decrypting
/// every `Protected="True"` element strictly in document order.
fn parse_root_element(
    reader: &mut Reader<&[u8]>,
    inner_stream: &mut InnerStreamCipher,
) -> Result<XmlElement, KdbxError> {
    let mut buf = Vec::new();
    let mut stack: Vec<XmlElement> = Vec::new();
    let mut finished_root: Option<XmlElement> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let el = element_from_start(&e)?;
                stack.push(el);
            }
            Ok(Event::Empty(e)) => {
                let mut el = element_from_start(&e)?;
                if el.is_protected() {
                    el.protected_value = Some(SecretString::from(String::new()));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(XmlNode::Element(el));
                } else {
                    finished_root = Some(el);
                }
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .xml10_content()
                    .map_err(|err| KdbxError::Xml(format!("XML text decode error: {err}")))?
                    .into_owned();
                if let Some(current) = stack.last_mut() {
                    push_text_node(&mut current.children, &text);
                }
            }
            Ok(Event::GeneralRef(e)) => {
                let resolved = resolve_general_ref(&e)?;
                if let Some(current) = stack.last_mut() {
                    push_text_node(&mut current.children, &resolved);
                }
            }
            Ok(Event::CData(e)) => {
                let text = String::from_utf8(e.into_inner().into_owned())
                    .map_err(|err| KdbxError::Xml(format!("XML CDATA UTF-8 error: {err}")))?;
                if let Some(current) = stack.last_mut() {
                    current.children.push(XmlNode::CData(text));
                }
            }
            Ok(Event::End(e)) => {
                let end_name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let mut el = stack.pop().ok_or_else(|| {
                    KdbxError::Xml(format!("unexpected closing tag </{end_name}>"))
                })?;
                if el.name != end_name {
                    return Err(KdbxError::Xml(format!(
                        "mismatched closing tag: expected </{}>, found </{end_name}>",
                        el.name
                    )));
                }
                if el.is_protected() {
                    let b64 = collect_text(&el);
                    let secret = decrypt_protected_value(&b64, inner_stream)?;
                    el.children.clear();
                    el.protected_value = Some(secret);
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(XmlNode::Element(el));
                } else {
                    finished_root = Some(el);
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => return Err(KdbxError::Xml(format!("XML parse error: {err}"))),
        }
        buf.clear();
    }

    if !stack.is_empty() {
        return Err(KdbxError::Xml("unclosed XML element before EOF".into()));
    }
    finished_root.ok_or_else(|| KdbxError::Xml("empty XML document".into()))
}

fn push_text_node(children: &mut Vec<XmlNode>, text: &str) {
    if let Some(XmlNode::Text(existing)) = children.last_mut() {
        existing.push_str(text);
    } else {
        children.push(XmlNode::Text(text.to_owned()));
    }
}

fn resolve_general_ref(e: &quick_xml::events::BytesRef<'_>) -> Result<String, KdbxError> {
    if let Some(ch) = e
        .resolve_char_ref()
        .map_err(|err| KdbxError::Xml(format!("invalid XML char reference: {err}")))?
    {
        return Ok(ch.to_string());
    }
    let name = e
        .decode()
        .map_err(|err| KdbxError::Xml(format!("invalid XML entity reference: {err}")))?;
    let resolved = match name.as_ref() {
        "lt" => "<",
        "gt" => ">",
        "amp" => "&",
        "quot" => "\"",
        "apos" => "'",
        other => return Ok(format!("&{other};")),
    };
    Ok(resolved.to_owned())
}

fn element_from_start(e: &BytesStart<'_>) -> Result<XmlElement, KdbxError> {
    let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
    let mut attributes = Vec::new();
    for attr in e.attributes() {
        let attr = attr.map_err(|err| KdbxError::Xml(format!("XML attribute error: {err}")))?;
        let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|err| KdbxError::Xml(format!("XML attribute normalize error: {err}")))?
            .into_owned();
        attributes.push((key, val));
    }
    Ok(XmlElement {
        name,
        attributes,
        children: Vec::new(),
        protected_value: None,
    })
}

fn decrypt_protected_value(
    base64_text: &str,
    inner_stream: &mut InnerStreamCipher,
) -> Result<SecretString, KdbxError> {
    let compact: String = base64_text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Ok(SecretString::from(String::new()));
    }
    let mut raw = Zeroizing::new(
        BASE64
            .decode(compact.as_bytes())
            .map_err(|err| KdbxError::Xml(format!("invalid base64 in Protected value: {err}")))?,
    );
    inner_stream.apply_keystream(&mut raw);
    let plain = String::from_utf8(raw.to_vec())
        .map_err(|err| KdbxError::Xml(format!("protected value is not valid UTF-8: {err}")))?;
    Ok(SecretString::from(plain))
}

fn encrypt_protected_value(secret: &SecretString, inner_stream: &mut InnerStreamCipher) -> String {
    let bytes = secret.expose_secret().as_bytes();
    if bytes.is_empty() {
        return String::new();
    }
    let mut buf = Zeroizing::new(bytes.to_vec());
    inner_stream.apply_keystream(&mut buf);
    BASE64.encode(&*buf)
}

fn collect_text(el: &XmlElement) -> String {
    let mut out = String::new();
    for node in &el.children {
        match node {
            XmlNode::Text(t) | XmlNode::CData(t) => out.push_str(t),
            XmlNode::Element(_) => {}
        }
    }
    out
}

fn parse_bool(text: &str) -> bool {
    let t = text.trim();
    t.eq_ignore_ascii_case("true") || t == "1"
}

fn parse_opt_bool(text: &str) -> Option<bool> {
    let t = text.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("null") {
        None
    } else {
        Some(parse_bool(t))
    }
}

fn parse_uuid(text: &str) -> Result<Uuid, KdbxError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Uuid::nil());
    }
    let bytes = BASE64
        .decode(trimmed.as_bytes())
        .map_err(|e| KdbxError::Xml(format!("invalid base64 UUID {trimmed:?}: {e}")))?;
    Uuid::from_slice(&bytes)
        .map_err(|e| KdbxError::Xml(format!("UUID must be 16 bytes, got {}: {e}", bytes.len())))
}

fn format_uuid(uuid: Uuid) -> String {
    BASE64.encode(uuid.as_bytes())
}

fn parse_timestamp(text: &str) -> Result<Option<VaultTime>, KdbxError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    // Try ISO-8601 / RFC 3339 first (KDBX 3.1).
    if trimmed.contains('-') && trimmed.contains('T') {
        let pieces = Pieces::parse(trimmed)
            .map_err(|e| KdbxError::Xml(format!("invalid ISO-8601 timestamp {trimmed:?}: {e}")))?;
        let (Some(time), Some(offset)) = (pieces.time(), pieces.to_numeric_offset()) else {
            return Err(KdbxError::Xml(format!(
                "ISO-8601 timestamp requires a time and offset: {trimmed:?}"
            )));
        };
        let utc = DateTime::from_parts(pieces.date(), time)
            .checked_sub(SignedDuration::from_secs(i64::from(offset.seconds())))
            .map_err(|e| KdbxError::Xml(format!("invalid ISO-8601 timestamp {trimmed:?}: {e}")))?;
        return Ok(Some(VaultTime::from_utc(utc)));
    }

    // Otherwise decode KDBX 4 base64-encoded 8-byte LE i64 seconds since 0001-01-01T00:00:00Z.
    let bytes = BASE64
        .decode(trimmed.as_bytes())
        .map_err(|e| KdbxError::Xml(format!("invalid base64 timestamp {trimmed:?}: {e}")))?;
    let arr: [u8; 8] = bytes.try_into().map_err(|_| {
        KdbxError::Xml(format!(
            "KDBX 4 timestamp {trimmed:?} must decode to 8 bytes"
        ))
    })?;
    let kdbx_secs = i64::from_le_bytes(arr);
    let unix_secs = kdbx_secs.saturating_sub(KEEPASS_UNIX_EPOCH_OFFSET_SECS);
    let dt = VaultTime::from_unix_seconds(unix_secs)
        .map_err(|e| KdbxError::Xml(format!("timestamp out of range: {unix_secs}: {e}")))?;
    Ok(Some(dt))
}

fn format_timestamp(dt: VaultTime, version: FormatVersion) -> String {
    match version {
        FormatVersion::V3_1 => dt.as_utc().strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        FormatVersion::V4_0 | FormatVersion::V4_1 => {
            let kdbx_secs = dt
                .unix_seconds()
                .saturating_add(KEEPASS_UNIX_EPOCH_OFFSET_SECS);
            BASE64.encode(kdbx_secs.to_le_bytes())
        }
    }
}

#[allow(clippy::type_complexity)]
fn decode_meta(
    el: XmlElement,
    remaining_expansion: &mut usize,
) -> Result<(Meta, BTreeMap<usize, (Vec<u8>, bool)>), KdbxError> {
    let mut meta = Meta::new(VaultTime::now());
    // Clear default timestamps so absent fields stay None unless present in XML.
    meta.database_name_changed = None;
    meta.database_description_changed = None;
    meta.default_user_name_changed = None;
    meta.master_key_changed = None;
    meta.recycle_bin_changed = None;
    meta.entry_templates_group_changed = None;
    meta.settings_changed = None;
    let mut v3_binaries = BTreeMap::new();

    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "Generator" => meta.generator = collect_text(&child),
            "HeaderHash" => {
                // KDBX 3.1 outer header hash inside <Meta>; omitted in KDBX 4.
            }
            "DatabaseName" => meta.database_name = collect_text(&child),
            "DatabaseNameChanged" => {
                meta.database_name_changed = parse_timestamp(&collect_text(&child))?;
            }
            "DatabaseDescription" => meta.database_description = collect_text(&child),
            "DatabaseDescriptionChanged" => {
                meta.database_description_changed = parse_timestamp(&collect_text(&child))?;
            }
            "DefaultUserName" => meta.default_user_name = collect_text(&child),
            "DefaultUserNameChanged" => {
                meta.default_user_name_changed = parse_timestamp(&collect_text(&child))?;
            }
            "MaintenanceHistoryDays" => {
                meta.maintenance_history_days = collect_text(&child).trim().parse().unwrap_or(365);
            }
            "Color" => meta.color = collect_text(&child),
            "MasterKeyChanged" => {
                meta.master_key_changed = parse_timestamp(&collect_text(&child))?;
            }
            "MasterKeyChangeRec" => {
                meta.master_key_change_rec = collect_text(&child).trim().parse().unwrap_or(-1);
            }
            "MasterKeyChangeForce" => {
                meta.master_key_change_force = collect_text(&child).trim().parse().unwrap_or(-1);
            }
            "MasterKeyChangeForceOnce" => {
                meta.master_key_change_force_once = Some(parse_bool(&collect_text(&child)));
            }
            "MemoryProtection" => meta.memory_protection = decode_memory_protection(child),
            "CustomIcons" => meta.custom_icons = decode_custom_icons(child)?,
            "RecycleBinEnabled" => meta.recycle_bin_enabled = parse_bool(&collect_text(&child)),
            "RecycleBinUUID" => meta.recycle_bin_uuid = parse_uuid(&collect_text(&child))?,
            "RecycleBinChanged" => {
                meta.recycle_bin_changed = parse_timestamp(&collect_text(&child))?;
            }
            "EntryTemplatesGroup" => {
                meta.entry_templates_group = parse_uuid(&collect_text(&child))?;
            }
            "EntryTemplatesGroupChanged" => {
                meta.entry_templates_group_changed = parse_timestamp(&collect_text(&child))?;
            }
            "HistoryMaxItems" => {
                meta.history_max_items = collect_text(&child).trim().parse().unwrap_or(10);
            }
            "HistoryMaxSize" => {
                meta.history_max_size = collect_text(&child)
                    .trim()
                    .parse()
                    .unwrap_or(6 * 1024 * 1024);
            }
            "LastSelectedGroup" => meta.last_selected_group = parse_uuid(&collect_text(&child))?,
            "LastTopVisibleGroup" => {
                meta.last_top_visible_group = parse_uuid(&collect_text(&child))?;
            }
            "SettingsChanged" => {
                meta.settings_changed = parse_timestamp(&collect_text(&child))?;
            }
            "Binaries" => {
                decode_v3_meta_binaries(child, &mut v3_binaries, remaining_expansion)?;
            }
            "CustomData" => meta.custom_data = decode_custom_data(child)?,
            _ => meta.unknown_elements.push(child),
        }
    }

    Ok((meta, v3_binaries))
}

fn decode_v3_meta_binaries(
    el: XmlElement,
    out: &mut BTreeMap<usize, (Vec<u8>, bool)>,
    remaining_expansion: &mut usize,
) -> Result<(), KdbxError> {
    for node in el.children {
        let XmlNode::Element(bin_el) = node else {
            continue;
        };
        if bin_el.name != "Binary" {
            continue;
        }
        let id_str = bin_el
            .attributes
            .iter()
            .find(|(k, _)| k == "ID")
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| KdbxError::Xml("KDBX 3.1 <Binary> missing ID attribute".into()))?;
        let id: usize = id_str
            .trim()
            .parse()
            .map_err(|e| KdbxError::Xml(format!("invalid <Binary ID={id_str:?}>: {e}")))?;
        let compressed = bin_el
            .attributes
            .iter()
            .find(|(k, _)| k == "Compressed")
            .is_some_and(|(_, v)| parse_bool(v));
        let protected = bin_el.is_protected();

        let text = if let Some(secret) = &bin_el.protected_value {
            secret.expose_secret().to_owned()
        } else {
            collect_text(&bin_el)
        };
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let raw = BASE64
            .decode(compact.as_bytes())
            .map_err(|e| KdbxError::Xml(format!("invalid base64 in KDBX 3.1 <Binary>: {e}")))?;

        let data = if compressed {
            let raw = Zeroizing::new(raw);
            let mut decoded = crate::decompress_gzip(&raw, *remaining_expansion)?;
            std::mem::take(&mut *decoded)
        } else {
            raw
        };
        *remaining_expansion = remaining_expansion
            .checked_sub(data.len())
            .ok_or(KdbxError::ResourceLimit("legacy attachment expansion"))?;

        out.insert(id, (data, protected));
    }
    Ok(())
}

fn decode_memory_protection(el: XmlElement) -> MemoryProtection {
    let mut mp = MemoryProtection::default();
    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "ProtectTitle" => mp.protect_title = parse_bool(&collect_text(&child)),
            "ProtectUserName" => mp.protect_user_name = parse_bool(&collect_text(&child)),
            "ProtectPassword" => mp.protect_password = parse_bool(&collect_text(&child)),
            "ProtectURL" => mp.protect_url = parse_bool(&collect_text(&child)),
            "ProtectNotes" => mp.protect_notes = parse_bool(&collect_text(&child)),
            _ => mp.unknown_elements.push(child),
        }
    }
    mp
}

fn decode_custom_icons(el: XmlElement) -> Result<Vec<CustomIcon>, KdbxError> {
    let mut icons = Vec::new();
    for node in el.children {
        let XmlNode::Element(icon_el) = node else {
            continue;
        };
        if icon_el.name != "Icon" {
            continue;
        }
        let mut uuid = Uuid::nil();
        let mut data = Vec::new();
        let mut name = None;
        let mut last_modification_time = None;
        let mut unknown_elements = Vec::new();

        for child_node in icon_el.children {
            let XmlNode::Element(child) = child_node else {
                continue;
            };
            match child.name.as_str() {
                "UUID" => uuid = parse_uuid(&collect_text(&child))?,
                "Data" => {
                    let compact: String = collect_text(&child)
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    data = BASE64
                        .decode(compact.as_bytes())
                        .map_err(|e| KdbxError::Xml(format!("invalid CustomIcon base64: {e}")))?;
                }
                "Name" => name = Some(collect_text(&child)),
                "LastModificationTime" => {
                    last_modification_time = parse_timestamp(&collect_text(&child))?;
                }
                _ => unknown_elements.push(child),
            }
        }

        icons.push(CustomIcon {
            uuid,
            data,
            name,
            last_modification_time,
            unknown_elements,
        });
    }
    Ok(icons)
}

fn decode_custom_data(el: XmlElement) -> Result<CustomData, KdbxError> {
    let mut cd = CustomData::default();
    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        if child.name == "Item" {
            let mut key = String::new();
            let mut value = String::new();
            let mut last_modification_time = None;
            let mut unknown_elements = Vec::new();

            for item_node in child.children {
                let XmlNode::Element(item_child) = item_node else {
                    continue;
                };
                match item_child.name.as_str() {
                    "Key" => key = collect_text(&item_child),
                    "Value" => value = collect_text(&item_child),
                    "LastModificationTime" => {
                        last_modification_time = parse_timestamp(&collect_text(&item_child))?;
                    }
                    _ => unknown_elements.push(item_child),
                }
            }

            cd.items.push(CustomDataItem {
                key,
                value,
                last_modification_time,
                unknown_elements,
            });
        } else {
            cd.unknown_elements.push(child);
        }
    }
    Ok(cd)
}

fn decode_root(el: XmlElement) -> Result<(Group, Vec<DeletedObject>, Vec<XmlElement>), KdbxError> {
    let mut group: Option<Group> = None;
    let mut deleted_objects = Vec::new();
    let mut unknown = Vec::new();

    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "Group" => group = Some(decode_group(child)?),
            "DeletedObjects" => deleted_objects = decode_deleted_objects(child)?,
            _ => unknown.push(child),
        }
    }

    let group = group.ok_or_else(|| KdbxError::Xml("<Root> missing <Group>".into()))?;
    Ok((group, deleted_objects, unknown))
}

fn decode_deleted_objects(el: XmlElement) -> Result<Vec<DeletedObject>, KdbxError> {
    let mut out = Vec::new();
    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        if child.name != "DeletedObject" {
            continue;
        }
        let mut uuid = Uuid::nil();
        let mut deletion_time = VaultTime::now();
        let mut unknown_elements = Vec::new();

        for sub_node in child.children {
            let XmlNode::Element(sub) = sub_node else {
                continue;
            };
            match sub.name.as_str() {
                "UUID" => uuid = parse_uuid(&collect_text(&sub))?,
                "DeletionTime" => {
                    if let Some(dt) = parse_timestamp(&collect_text(&sub))? {
                        deletion_time = dt;
                    }
                }
                _ => unknown_elements.push(sub),
            }
        }

        out.push(DeletedObject {
            uuid,
            deletion_time,
            unknown_elements,
        });
    }
    Ok(out)
}

fn decode_times(el: XmlElement) -> Result<Times, KdbxError> {
    let mut times = Times {
        creation_time: None,
        last_modification_time: None,
        last_access_time: None,
        expiry_time: None,
        expires: false,
        usage_count: 0,
        location_changed: None,
        unknown_elements: Vec::new(),
    };

    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "CreationTime" => times.creation_time = parse_timestamp(&collect_text(&child))?,
            "LastModificationTime" => {
                times.last_modification_time = parse_timestamp(&collect_text(&child))?;
            }
            "LastAccessTime" => times.last_access_time = parse_timestamp(&collect_text(&child))?,
            "ExpiryTime" => times.expiry_time = parse_timestamp(&collect_text(&child))?,
            "Expires" => times.expires = parse_bool(&collect_text(&child)),
            "UsageCount" => times.usage_count = collect_text(&child).trim().parse().unwrap_or(0),
            "LocationChanged" => times.location_changed = parse_timestamp(&collect_text(&child))?,
            _ => times.unknown_elements.push(child),
        }
    }
    Ok(times)
}

fn decode_group(el: XmlElement) -> Result<Group, KdbxError> {
    let mut group = Group {
        uuid: Uuid::nil(),
        name: String::new(),
        notes: String::new(),
        icon_id: 48,
        custom_icon_uuid: None,
        times: Times {
            creation_time: None,
            last_modification_time: None,
            last_access_time: None,
            expiry_time: None,
            expires: false,
            usage_count: 0,
            location_changed: None,
            unknown_elements: Vec::new(),
        },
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
    };

    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "UUID" => group.uuid = parse_uuid(&collect_text(&child))?,
            "Name" => group.name = collect_text(&child),
            "Notes" => group.notes = collect_text(&child),
            "IconID" => group.icon_id = collect_text(&child).trim().parse().unwrap_or(48),
            "CustomIconUUID" => {
                let text = collect_text(&child);
                if !text.trim().is_empty() {
                    group.custom_icon_uuid = Some(parse_uuid(&text)?);
                }
            }
            "Times" => group.times = decode_times(child)?,
            "IsExpanded" => group.is_expanded = parse_bool(&collect_text(&child)),
            "DefaultAutoTypeSequence" => group.default_auto_type_sequence = collect_text(&child),
            "EnableAutoType" => group.enable_auto_type = parse_opt_bool(&collect_text(&child)),
            "EnableSearching" => group.enable_searching = parse_opt_bool(&collect_text(&child)),
            "LastTopVisibleEntry" => {
                group.last_top_visible_entry = parse_uuid(&collect_text(&child))?;
            }
            "Tags" => group.tags = Some(collect_text(&child)),
            "PreviousParentGroup" => {
                let text = collect_text(&child);
                if !text.trim().is_empty() {
                    group.previous_parent_group = Some(parse_uuid(&text)?);
                }
            }
            "CustomData" => group.custom_data = decode_custom_data(child)?,
            "Entry" => group.entries.push(decode_entry(child)?),
            "Group" => group.groups.push(decode_group(child)?),
            _ => group.unknown_elements.push(child),
        }
    }

    Ok(group)
}

fn decode_entry(el: XmlElement) -> Result<Entry, KdbxError> {
    let mut entry = Entry {
        uuid: Uuid::nil(),
        icon_id: 0,
        custom_icon_uuid: None,
        foreground_color: String::new(),
        background_color: String::new(),
        override_url: String::new(),
        tags: String::new(),
        previous_parent_group: None,
        quality_check: None,
        times: Times {
            creation_time: None,
            last_modification_time: None,
            last_access_time: None,
            expiry_time: None,
            expires: false,
            usage_count: 0,
            location_changed: None,
            unknown_elements: Vec::new(),
        },
        strings: Vec::new(),
        binaries: Vec::new(),
        auto_type: None,
        custom_data: CustomData::default(),
        history: Vec::new(),
        unknown_elements: Vec::new(),
    };

    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "UUID" => entry.uuid = parse_uuid(&collect_text(&child))?,
            "IconID" => entry.icon_id = collect_text(&child).trim().parse().unwrap_or(0),
            "CustomIconUUID" => {
                let text = collect_text(&child);
                if !text.trim().is_empty() {
                    entry.custom_icon_uuid = Some(parse_uuid(&text)?);
                }
            }
            "ForegroundColor" => entry.foreground_color = collect_text(&child),
            "BackgroundColor" => entry.background_color = collect_text(&child),
            "OverrideURL" => entry.override_url = collect_text(&child),
            "Tags" => entry.tags = collect_text(&child),
            "PreviousParentGroup" => {
                let text = collect_text(&child);
                if !text.trim().is_empty() {
                    entry.previous_parent_group = Some(parse_uuid(&text)?);
                }
            }
            "QualityCheck" => entry.quality_check = Some(parse_bool(&collect_text(&child))),
            "Times" => entry.times = decode_times(child)?,
            "String" => entry.strings.push(decode_entry_string(child)),
            "Binary" => entry.binaries.push(decode_binary_ref(child)?),
            "AutoType" => entry.auto_type = Some(decode_auto_type(child)),
            "CustomData" => entry.custom_data = decode_custom_data(child)?,
            "History" => {
                for hist_node in child.children {
                    if let XmlNode::Element(hist_el) = hist_node
                        && hist_el.name == "Entry"
                    {
                        entry.history.push(decode_entry(hist_el)?);
                    }
                }
            }
            _ => entry.unknown_elements.push(child),
        }
    }

    Ok(entry)
}

fn decode_entry_string(el: XmlElement) -> EntryString {
    let mut key = String::new();
    let mut value = EntryValue::Plain(Zeroizing::new(String::new()));
    let mut extra_attributes = Vec::new();

    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "Key" => key = collect_text(&child),
            "Value" => {
                for (k, v) in &child.attributes {
                    if k != "Protected" {
                        extra_attributes.push((k.clone(), v.clone()));
                    }
                }
                if let Some(secret) = child.protected_value {
                    value = EntryValue::Protected(secret);
                } else {
                    value = EntryValue::Plain(Zeroizing::new(collect_text(&child)));
                }
            }
            _ => {}
        }
    }

    EntryString {
        key,
        value,
        extra_attributes,
    }
}

fn decode_binary_ref(el: XmlElement) -> Result<BinaryRef, KdbxError> {
    let mut key = String::new();
    let mut ref_id = None;

    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "Key" => key = collect_text(&child),
            "Value" => {
                if let Some((_, val)) = child.attributes.iter().find(|(k, _)| k == "Ref") {
                    let parsed: usize = val.trim().parse().map_err(|e| {
                        KdbxError::Xml(format!("invalid <Binary><Value Ref={val:?}>: {e}"))
                    })?;
                    ref_id = Some(parsed);
                }
            }
            _ => {}
        }
    }

    let ref_id =
        ref_id.ok_or_else(|| KdbxError::Xml("<Binary> missing <Value Ref=\"...\"/>".into()))?;
    Ok(BinaryRef { key, ref_id })
}

fn decode_auto_type(el: XmlElement) -> AutoType {
    let mut at = AutoType::default();
    for node in el.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "Enabled" => at.enabled = parse_bool(&collect_text(&child)),
            "DataTransferObfuscation" => {
                at.data_transfer_obfuscation = collect_text(&child).trim().parse().unwrap_or(0);
            }
            "DefaultSequence" => at.default_sequence = Some(collect_text(&child)),
            "Association" => {
                let mut window = String::new();
                let mut keystroke_sequence = String::new();
                let mut unknown_elements = Vec::new();
                for sub_node in child.children {
                    let XmlNode::Element(sub) = sub_node else {
                        continue;
                    };
                    match sub.name.as_str() {
                        "Window" => window = collect_text(&sub),
                        "KeystrokeSequence" => keystroke_sequence = collect_text(&sub),
                        _ => unknown_elements.push(sub),
                    }
                }
                at.associations.push(AutoTypeAssociation {
                    window,
                    keystroke_sequence,
                    unknown_elements,
                });
            }
            _ => at.unknown_elements.push(child),
        }
    }
    at
}

/// Serializes the database XML document for KDBX 4.0 / 4.1 while encrypting
/// every `Protected="True"` value in exact document order using `inner_stream`.
///
/// # Errors
/// Returns [`KdbxError::Xml`] if XML writing fails.
pub fn write_xml(
    meta: &Meta,
    root: &Group,
    deleted_objects: &[DeletedObject],
    root_unknown_elements: &[XmlElement],
    file_unknown_elements: &[XmlElement],
    version: FormatVersion,
    inner_stream: &mut InnerStreamCipher,
) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let mut writer = Writer::new(Cursor::new(Vec::with_capacity(4096)));

    writer
        .write_event(Event::Decl(BytesDecl::new(
            "1.0",
            Some("utf-8"),
            Some("yes"),
        )))
        .map_err(xml_err)?;
    writer
        .write_event(Event::Start(BytesStart::new("KeePassFile")))
        .map_err(xml_err)?;

    write_meta(&mut writer, meta, version, inner_stream)?;

    writer
        .write_event(Event::Start(BytesStart::new("Root")))
        .map_err(xml_err)?;
    write_group(&mut writer, root, version, inner_stream)?;
    write_deleted_objects(&mut writer, deleted_objects, version, inner_stream)?;
    for unknown in root_unknown_elements {
        write_unknown_element(&mut writer, unknown, inner_stream)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("Root")))
        .map_err(xml_err)?;

    for unknown in file_unknown_elements {
        write_unknown_element(&mut writer, unknown, inner_stream)?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("KeePassFile")))
        .map_err(xml_err)?;

    Ok(Zeroizing::new(writer.into_inner().into_inner()))
}

fn xml_err(e: impl std::fmt::Display) -> KdbxError {
    KdbxError::Xml(e.to_string())
}

fn write_text_element(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    tag: &str,
    text: &str,
) -> Result<(), KdbxError> {
    if text.is_empty() {
        writer
            .write_event(Event::Empty(BytesStart::new(tag)))
            .map_err(xml_err)?;
    } else {
        writer
            .write_event(Event::Start(BytesStart::new(tag)))
            .map_err(xml_err)?;
        writer
            .write_event(Event::Text(BytesText::new(text)))
            .map_err(xml_err)?;
        writer
            .write_event(Event::End(BytesEnd::new(tag)))
            .map_err(xml_err)?;
    }
    Ok(())
}

fn write_opt_timestamp(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    tag: &str,
    dt: Option<VaultTime>,
    version: FormatVersion,
) -> Result<(), KdbxError> {
    if let Some(dt) = dt {
        write_text_element(writer, tag, &format_timestamp(dt, version))?;
    }
    Ok(())
}

const fn bool_str(v: bool) -> &'static str {
    if v { "True" } else { "False" }
}

const fn opt_bool_str(v: Option<bool>) -> &'static str {
    match v {
        None => "null",
        Some(true) => "True",
        Some(false) => "False",
    }
}

#[allow(clippy::too_many_lines)]
fn write_meta(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    meta: &Meta,
    version: FormatVersion,
    inner_stream: &mut InnerStreamCipher,
) -> Result<(), KdbxError> {
    writer
        .write_event(Event::Start(BytesStart::new("Meta")))
        .map_err(xml_err)?;

    write_text_element(writer, "Generator", &meta.generator)?;
    write_text_element(writer, "DatabaseName", &meta.database_name)?;
    write_opt_timestamp(
        writer,
        "DatabaseNameChanged",
        meta.database_name_changed,
        version,
    )?;
    write_text_element(writer, "DatabaseDescription", &meta.database_description)?;
    write_opt_timestamp(
        writer,
        "DatabaseDescriptionChanged",
        meta.database_description_changed,
        version,
    )?;
    write_text_element(writer, "DefaultUserName", &meta.default_user_name)?;
    write_opt_timestamp(
        writer,
        "DefaultUserNameChanged",
        meta.default_user_name_changed,
        version,
    )?;
    write_text_element(
        writer,
        "MaintenanceHistoryDays",
        &meta.maintenance_history_days.to_string(),
    )?;
    write_text_element(writer, "Color", &meta.color)?;
    write_opt_timestamp(writer, "MasterKeyChanged", meta.master_key_changed, version)?;
    write_text_element(
        writer,
        "MasterKeyChangeRec",
        &meta.master_key_change_rec.to_string(),
    )?;
    write_text_element(
        writer,
        "MasterKeyChangeForce",
        &meta.master_key_change_force.to_string(),
    )?;
    if let Some(force_once) = meta.master_key_change_force_once {
        write_text_element(writer, "MasterKeyChangeForceOnce", bool_str(force_once))?;
    }

    writer
        .write_event(Event::Start(BytesStart::new("MemoryProtection")))
        .map_err(xml_err)?;
    write_text_element(
        writer,
        "ProtectTitle",
        bool_str(meta.memory_protection.protect_title),
    )?;
    write_text_element(
        writer,
        "ProtectUserName",
        bool_str(meta.memory_protection.protect_user_name),
    )?;
    write_text_element(
        writer,
        "ProtectPassword",
        bool_str(meta.memory_protection.protect_password),
    )?;
    write_text_element(
        writer,
        "ProtectURL",
        bool_str(meta.memory_protection.protect_url),
    )?;
    write_text_element(
        writer,
        "ProtectNotes",
        bool_str(meta.memory_protection.protect_notes),
    )?;
    for unknown in &meta.memory_protection.unknown_elements {
        write_unknown_element(writer, unknown, inner_stream)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("MemoryProtection")))
        .map_err(xml_err)?;

    if !meta.custom_icons.is_empty() {
        writer
            .write_event(Event::Start(BytesStart::new("CustomIcons")))
            .map_err(xml_err)?;
        for icon in &meta.custom_icons {
            writer
                .write_event(Event::Start(BytesStart::new("Icon")))
                .map_err(xml_err)?;
            write_text_element(writer, "UUID", &format_uuid(icon.uuid))?;
            write_text_element(writer, "Data", &BASE64.encode(&icon.data))?;
            if let Some(name) = &icon.name {
                write_text_element(writer, "Name", name)?;
            }
            write_opt_timestamp(
                writer,
                "LastModificationTime",
                icon.last_modification_time,
                version,
            )?;
            for unknown in &icon.unknown_elements {
                write_unknown_element(writer, unknown, inner_stream)?;
            }
            writer
                .write_event(Event::End(BytesEnd::new("Icon")))
                .map_err(xml_err)?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("CustomIcons")))
            .map_err(xml_err)?;
    }

    write_text_element(
        writer,
        "RecycleBinEnabled",
        bool_str(meta.recycle_bin_enabled),
    )?;
    write_text_element(
        writer,
        "RecycleBinUUID",
        &format_uuid(meta.recycle_bin_uuid),
    )?;
    write_opt_timestamp(
        writer,
        "RecycleBinChanged",
        meta.recycle_bin_changed,
        version,
    )?;
    write_text_element(
        writer,
        "EntryTemplatesGroup",
        &format_uuid(meta.entry_templates_group),
    )?;
    write_opt_timestamp(
        writer,
        "EntryTemplatesGroupChanged",
        meta.entry_templates_group_changed,
        version,
    )?;
    write_text_element(
        writer,
        "HistoryMaxItems",
        &meta.history_max_items.to_string(),
    )?;
    write_text_element(writer, "HistoryMaxSize", &meta.history_max_size.to_string())?;
    write_text_element(
        writer,
        "LastSelectedGroup",
        &format_uuid(meta.last_selected_group),
    )?;
    write_text_element(
        writer,
        "LastTopVisibleGroup",
        &format_uuid(meta.last_top_visible_group),
    )?;
    write_opt_timestamp(writer, "SettingsChanged", meta.settings_changed, version)?;

    if !meta.custom_data.is_empty() {
        write_custom_data(writer, &meta.custom_data, version, inner_stream)?;
    }

    for unknown in &meta.unknown_elements {
        write_unknown_element(writer, unknown, inner_stream)?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("Meta")))
        .map_err(xml_err)?;
    Ok(())
}

fn write_custom_data(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    custom_data: &CustomData,
    version: FormatVersion,
    inner_stream: &mut InnerStreamCipher,
) -> Result<(), KdbxError> {
    writer
        .write_event(Event::Start(BytesStart::new("CustomData")))
        .map_err(xml_err)?;
    for item in &custom_data.items {
        writer
            .write_event(Event::Start(BytesStart::new("Item")))
            .map_err(xml_err)?;
        write_text_element(writer, "Key", &item.key)?;
        write_text_element(writer, "Value", &item.value)?;
        write_opt_timestamp(
            writer,
            "LastModificationTime",
            item.last_modification_time,
            version,
        )?;
        for unknown in &item.unknown_elements {
            write_unknown_element(writer, unknown, inner_stream)?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("Item")))
            .map_err(xml_err)?;
    }
    for unknown in &custom_data.unknown_elements {
        write_unknown_element(writer, unknown, inner_stream)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("CustomData")))
        .map_err(xml_err)?;
    Ok(())
}

fn write_times(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    times: &Times,
    version: FormatVersion,
    inner_stream: &mut InnerStreamCipher,
) -> Result<(), KdbxError> {
    writer
        .write_event(Event::Start(BytesStart::new("Times")))
        .map_err(xml_err)?;
    write_opt_timestamp(writer, "CreationTime", times.creation_time, version)?;
    write_opt_timestamp(
        writer,
        "LastModificationTime",
        times.last_modification_time,
        version,
    )?;
    write_opt_timestamp(writer, "LastAccessTime", times.last_access_time, version)?;
    write_opt_timestamp(writer, "ExpiryTime", times.expiry_time, version)?;
    write_text_element(writer, "Expires", bool_str(times.expires))?;
    write_text_element(writer, "UsageCount", &times.usage_count.to_string())?;
    write_opt_timestamp(writer, "LocationChanged", times.location_changed, version)?;
    for unknown in &times.unknown_elements {
        write_unknown_element(writer, unknown, inner_stream)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("Times")))
        .map_err(xml_err)?;
    Ok(())
}

fn write_group(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    group: &Group,
    version: FormatVersion,
    inner_stream: &mut InnerStreamCipher,
) -> Result<(), KdbxError> {
    writer
        .write_event(Event::Start(BytesStart::new("Group")))
        .map_err(xml_err)?;

    write_text_element(writer, "UUID", &format_uuid(group.uuid))?;
    write_text_element(writer, "Name", &group.name)?;
    write_text_element(writer, "Notes", &group.notes)?;
    write_text_element(writer, "IconID", &group.icon_id.to_string())?;
    if let Some(icon_uuid) = group.custom_icon_uuid {
        write_text_element(writer, "CustomIconUUID", &format_uuid(icon_uuid))?;
    }
    write_times(writer, &group.times, version, inner_stream)?;
    write_text_element(writer, "IsExpanded", bool_str(group.is_expanded))?;
    write_text_element(
        writer,
        "DefaultAutoTypeSequence",
        &group.default_auto_type_sequence,
    )?;
    write_text_element(
        writer,
        "EnableAutoType",
        opt_bool_str(group.enable_auto_type),
    )?;
    write_text_element(
        writer,
        "EnableSearching",
        opt_bool_str(group.enable_searching),
    )?;
    write_text_element(
        writer,
        "LastTopVisibleEntry",
        &format_uuid(group.last_top_visible_entry),
    )?;
    if let Some(tags) = &group.tags {
        write_text_element(writer, "Tags", tags)?;
    }
    if let Some(prev_parent) = group.previous_parent_group {
        write_text_element(writer, "PreviousParentGroup", &format_uuid(prev_parent))?;
    }
    if !group.custom_data.is_empty() {
        write_custom_data(writer, &group.custom_data, version, inner_stream)?;
    }

    for unknown in &group.unknown_elements {
        write_unknown_element(writer, unknown, inner_stream)?;
    }

    for entry in &group.entries {
        write_entry(writer, entry, version, inner_stream, true)?;
    }
    for sub in &group.groups {
        write_group(writer, sub, version, inner_stream)?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("Group")))
        .map_err(xml_err)?;
    Ok(())
}

fn write_entry(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    entry: &Entry,
    version: FormatVersion,
    inner_stream: &mut InnerStreamCipher,
    include_history: bool,
) -> Result<(), KdbxError> {
    writer
        .write_event(Event::Start(BytesStart::new("Entry")))
        .map_err(xml_err)?;

    write_text_element(writer, "UUID", &format_uuid(entry.uuid))?;
    write_text_element(writer, "IconID", &entry.icon_id.to_string())?;
    if let Some(icon_uuid) = entry.custom_icon_uuid {
        write_text_element(writer, "CustomIconUUID", &format_uuid(icon_uuid))?;
    }
    write_text_element(writer, "ForegroundColor", &entry.foreground_color)?;
    write_text_element(writer, "BackgroundColor", &entry.background_color)?;
    write_text_element(writer, "OverrideURL", &entry.override_url)?;
    write_text_element(writer, "Tags", &entry.tags)?;
    if let Some(prev_parent) = entry.previous_parent_group {
        write_text_element(writer, "PreviousParentGroup", &format_uuid(prev_parent))?;
    }
    if let Some(qc) = entry.quality_check {
        write_text_element(writer, "QualityCheck", bool_str(qc))?;
    }
    write_times(writer, &entry.times, version, inner_stream)?;

    for field in &entry.strings {
        write_entry_string(writer, field, inner_stream)?;
    }

    for bin in &entry.binaries {
        writer
            .write_event(Event::Start(BytesStart::new("Binary")))
            .map_err(xml_err)?;
        write_text_element(writer, "Key", &bin.key)?;
        let mut val_tag = BytesStart::new("Value");
        let ref_str = bin.ref_id.to_string();
        val_tag.push_attribute(("Ref", ref_str.as_str()));
        writer.write_event(Event::Empty(val_tag)).map_err(xml_err)?;
        writer
            .write_event(Event::End(BytesEnd::new("Binary")))
            .map_err(xml_err)?;
    }

    if let Some(at) = &entry.auto_type {
        write_auto_type(writer, at, inner_stream)?;
    }

    if !entry.custom_data.is_empty() {
        write_custom_data(writer, &entry.custom_data, version, inner_stream)?;
    }

    for unknown in &entry.unknown_elements {
        write_unknown_element(writer, unknown, inner_stream)?;
    }

    if include_history && !entry.history.is_empty() {
        writer
            .write_event(Event::Start(BytesStart::new("History")))
            .map_err(xml_err)?;
        for hist_entry in &entry.history {
            write_entry(writer, hist_entry, version, inner_stream, false)?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("History")))
            .map_err(xml_err)?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("Entry")))
        .map_err(xml_err)?;
    Ok(())
}

fn write_entry_string(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    field: &EntryString,
    inner_stream: &mut InnerStreamCipher,
) -> Result<(), KdbxError> {
    writer
        .write_event(Event::Start(BytesStart::new("String")))
        .map_err(xml_err)?;
    write_text_element(writer, "Key", &field.key)?;

    let mut val_tag = BytesStart::new("Value");
    match &field.value {
        EntryValue::Plain(plain) => {
            for (k, v) in &field.extra_attributes {
                val_tag.push_attribute((k.as_str(), v.as_str()));
            }
            if plain.is_empty() {
                writer.write_event(Event::Empty(val_tag)).map_err(xml_err)?;
            } else {
                writer.write_event(Event::Start(val_tag)).map_err(xml_err)?;
                writer
                    .write_event(Event::Text(BytesText::new(plain)))
                    .map_err(xml_err)?;
                writer
                    .write_event(Event::End(BytesEnd::new("Value")))
                    .map_err(xml_err)?;
            }
        }
        EntryValue::Protected(secret) => {
            val_tag.push_attribute(("Protected", "True"));
            for (k, v) in &field.extra_attributes {
                val_tag.push_attribute((k.as_str(), v.as_str()));
            }
            let encoded = encrypt_protected_value(secret, inner_stream);
            if encoded.is_empty() {
                writer.write_event(Event::Empty(val_tag)).map_err(xml_err)?;
            } else {
                writer.write_event(Event::Start(val_tag)).map_err(xml_err)?;
                writer
                    .write_event(Event::Text(BytesText::new(&encoded)))
                    .map_err(xml_err)?;
                writer
                    .write_event(Event::End(BytesEnd::new("Value")))
                    .map_err(xml_err)?;
            }
        }
    }

    writer
        .write_event(Event::End(BytesEnd::new("String")))
        .map_err(xml_err)?;
    Ok(())
}

fn write_auto_type(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    at: &AutoType,
    inner_stream: &mut InnerStreamCipher,
) -> Result<(), KdbxError> {
    writer
        .write_event(Event::Start(BytesStart::new("AutoType")))
        .map_err(xml_err)?;
    write_text_element(writer, "Enabled", bool_str(at.enabled))?;
    write_text_element(
        writer,
        "DataTransferObfuscation",
        &at.data_transfer_obfuscation.to_string(),
    )?;
    if let Some(seq) = &at.default_sequence {
        write_text_element(writer, "DefaultSequence", seq)?;
    }
    for assoc in &at.associations {
        writer
            .write_event(Event::Start(BytesStart::new("Association")))
            .map_err(xml_err)?;
        write_text_element(writer, "Window", &assoc.window)?;
        write_text_element(writer, "KeystrokeSequence", &assoc.keystroke_sequence)?;
        for unknown in &assoc.unknown_elements {
            write_unknown_element(writer, unknown, inner_stream)?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("Association")))
            .map_err(xml_err)?;
    }
    for unknown in &at.unknown_elements {
        write_unknown_element(writer, unknown, inner_stream)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("AutoType")))
        .map_err(xml_err)?;
    Ok(())
}

fn write_deleted_objects(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    deleted: &[DeletedObject],
    version: FormatVersion,
    inner_stream: &mut InnerStreamCipher,
) -> Result<(), KdbxError> {
    if deleted.is_empty() {
        return Ok(());
    }
    writer
        .write_event(Event::Start(BytesStart::new("DeletedObjects")))
        .map_err(xml_err)?;
    for obj in deleted {
        writer
            .write_event(Event::Start(BytesStart::new("DeletedObject")))
            .map_err(xml_err)?;
        write_text_element(writer, "UUID", &format_uuid(obj.uuid))?;
        write_text_element(
            writer,
            "DeletionTime",
            &format_timestamp(obj.deletion_time, version),
        )?;
        for unknown in &obj.unknown_elements {
            write_unknown_element(writer, unknown, inner_stream)?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("DeletedObject")))
            .map_err(xml_err)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("DeletedObjects")))
        .map_err(xml_err)?;
    Ok(())
}

fn write_unknown_element(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    el: &XmlElement,
    inner_stream: &mut InnerStreamCipher,
) -> Result<(), KdbxError> {
    let mut start = BytesStart::new(el.name.as_str());
    for (k, v) in &el.attributes {
        start.push_attribute((k.as_str(), v.as_str()));
    }

    if let Some(secret) = &el.protected_value {
        let encoded = encrypt_protected_value(secret, inner_stream);
        if encoded.is_empty() {
            writer.write_event(Event::Empty(start)).map_err(xml_err)?;
        } else {
            writer.write_event(Event::Start(start)).map_err(xml_err)?;
            writer
                .write_event(Event::Text(BytesText::new(&encoded)))
                .map_err(xml_err)?;
            writer
                .write_event(Event::End(BytesEnd::new(el.name.as_str())))
                .map_err(xml_err)?;
        }
        return Ok(());
    }

    if el.children.is_empty() {
        writer.write_event(Event::Empty(start)).map_err(xml_err)?;
        return Ok(());
    }

    writer.write_event(Event::Start(start)).map_err(xml_err)?;
    for node in &el.children {
        match node {
            XmlNode::Element(child) => write_unknown_element(writer, child, inner_stream)?,
            XmlNode::Text(t) => {
                writer
                    .write_event(Event::Text(BytesText::new(t)))
                    .map_err(xml_err)?;
            }
            XmlNode::CData(c) => {
                writer
                    .write_event(Event::CData(BytesCData::new(c)))
                    .map_err(xml_err)?;
            }
        }
    }
    writer
        .write_event(Event::End(BytesEnd::new(el.name.as_str())))
        .map_err(xml_err)?;
    Ok(())
}

/// Converts extracted KDBX 3.1 `<Meta><Binaries>` map into a dense [`BinaryPool`],
/// remapping entry `BinaryRef` IDs if KDBX 3.1 IDs were sparse.
pub fn populate_v3_binaries(
    v3_binaries: BTreeMap<usize, (Vec<u8>, bool)>,
    root: &mut Group,
) -> BinaryPool {
    let mut pool = BinaryPool::new();
    if v3_binaries.is_empty() {
        return pool;
    }
    let mut id_map = std::collections::HashMap::new();
    for (old_id, (data, protected)) in v3_binaries {
        let new_id = pool.push_raw(data, protected);
        id_map.insert(old_id, new_id);
    }
    remap_v3_refs(root, &id_map);
    pool
}

fn remap_v3_refs(group: &mut Group, map: &std::collections::HashMap<usize, usize>) {
    for entry in &mut group.entries {
        remap_v3_entry_refs(entry, map);
    }
    for sub in &mut group.groups {
        remap_v3_refs(sub, map);
    }
}

fn remap_v3_entry_refs(entry: &mut Entry, map: &std::collections::HashMap<usize, usize>) {
    for bin in &mut entry.binaries {
        if let Some(&new_id) = map.get(&bin.ref_id) {
            bin.ref_id = new_id;
        }
    }
    for hist in &mut entry.history {
        remap_v3_entry_refs(hist, map);
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::{BASE64, Engine, FormatVersion, KdbxError, format_timestamp, parse_timestamp};

    #[test]
    fn kee_pass_date_range_round_trips() -> Result<(), KdbxError> {
        for (text, seconds) in [
            ("0001-01-01T00:00:00Z", 0_i64),
            ("1970-01-01T00:00:00Z", 62_135_596_800),
            ("9999-12-31T23:59:59Z", 315_537_897_599),
        ] {
            let wire = BASE64.encode(seconds.to_le_bytes());
            let iso_date = parse_timestamp(text)?;
            assert_eq!(parse_timestamp(&wire)?, iso_date);
            let date = iso_date.ok_or_else(|| KdbxError::Xml("missing test timestamp".into()))?;
            assert_eq!(format_timestamp(date, FormatVersion::V3_1), text);
            assert_eq!(format_timestamp(date, FormatVersion::V4_0), wire);
            assert_eq!(format_timestamp(date, FormatVersion::V4_1), wire);
        }
        Ok(())
    }

    #[test]
    fn fractional_pre_epoch_time_uses_the_containing_utc_second() -> Result<(), KdbxError> {
        let date = parse_timestamp("1970-01-01T00:59:59.750+01:00")?
            .ok_or_else(|| KdbxError::Xml("missing test timestamp".into()))?;
        assert_eq!(date.unix_seconds(), -1);
        assert_eq!(date.as_utc().subsec_nanosecond(), 750_000_000);
        assert_eq!(
            format_timestamp(date, FormatVersion::V4_1),
            BASE64.encode(62_135_596_799_i64.to_le_bytes())
        );
        assert_eq!(
            format_timestamp(date, FormatVersion::V3_1),
            "1969-12-31T23:59:59Z"
        );
        Ok(())
    }
}
