//! Deterministic canonical hashing and content comparison helpers for KDBX
//! objects, used for equal-timestamp tie-breaking and history deduplication.

use chrono::{DateTime, Utc};
use mykeepass_kdbx::{
    AutoType, AutoTypeAssociation, BinaryPool, BinaryRef, CustomData, CustomDataItem, CustomIcon,
    Entry, EntryString, EntryValue, Group, XmlElement, XmlNode,
};
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};

/// Feeds a length-prefixed byte slice into a SHA-256 hasher.
fn feed_bytes(h: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    h.update(len.to_le_bytes());
    h.update(bytes);
}

fn feed_str(h: &mut Sha256, s: &str) {
    feed_bytes(h, s.as_bytes());
}

fn feed_opt_str(h: &mut Sha256, s: Option<&str>) {
    match s {
        Some(val) => {
            h.update([1u8]);
            feed_str(h, val);
        }
        None => h.update([0u8]),
    }
}

fn feed_opt_bool(h: &mut Sha256, b: Option<bool>) {
    match b {
        Some(true) => h.update([2u8]),
        Some(false) => h.update([1u8]),
        None => h.update([0u8]),
    }
}

fn feed_opt_time(h: &mut Sha256, dt: Option<DateTime<Utc>>) {
    match dt {
        Some(t) => {
            h.update([1u8]);
            h.update(t.timestamp().to_le_bytes());
            h.update(t.timestamp_subsec_nanos().to_le_bytes());
        }
        None => h.update([0u8]),
    }
}

fn feed_opt_uuid(h: &mut Sha256, u: Option<uuid::Uuid>) {
    match u {
        Some(id) => {
            h.update([1u8]);
            h.update(id.as_bytes());
        }
        None => h.update([0u8]),
    }
}

fn feed_xml_node(h: &mut Sha256, node: &XmlNode) {
    match node {
        XmlNode::Element(el) => {
            h.update([1u8]);
            feed_xml_element(h, el);
        }
        XmlNode::Text(t) => {
            h.update([2u8]);
            feed_str(h, t);
        }
        XmlNode::CData(c) => {
            h.update([3u8]);
            feed_str(h, c);
        }
    }
}

fn feed_xml_element(h: &mut Sha256, el: &XmlElement) {
    feed_str(h, &el.name);
    let attr_len = u64::try_from(el.attributes.len()).unwrap_or(u64::MAX);
    h.update(attr_len.to_le_bytes());
    for (k, v) in &el.attributes {
        feed_str(h, k);
        feed_str(h, v);
    }
    let child_len = u64::try_from(el.children.len()).unwrap_or(u64::MAX);
    h.update(child_len.to_le_bytes());
    for c in &el.children {
        feed_xml_node(h, c);
    }
    feed_opt_str(
        h,
        el.protected_value.as_ref().map(ExposeSecret::expose_secret),
    );
}

fn feed_xml_elements(h: &mut Sha256, elems: &[XmlElement]) {
    let len = u64::try_from(elems.len()).unwrap_or(u64::MAX);
    h.update(len.to_le_bytes());
    for el in elems {
        feed_xml_element(h, el);
    }
}

fn feed_custom_data_item(h: &mut Sha256, item: &CustomDataItem) {
    feed_str(h, &item.key);
    feed_str(h, &item.value);
    feed_opt_time(h, item.last_modification_time);
    feed_xml_elements(h, &item.unknown_elements);
}

fn feed_custom_data(h: &mut Sha256, cd: &CustomData) {
    let len = u64::try_from(cd.items.len()).unwrap_or(u64::MAX);
    h.update(len.to_le_bytes());
    for item in &cd.items {
        feed_custom_data_item(h, item);
    }
    feed_xml_elements(h, &cd.unknown_elements);
}

fn feed_auto_type_assoc(h: &mut Sha256, assoc: &AutoTypeAssociation) {
    feed_str(h, &assoc.window);
    feed_str(h, &assoc.keystroke_sequence);
    feed_xml_elements(h, &assoc.unknown_elements);
}

fn feed_auto_type(h: &mut Sha256, at: Option<&AutoType>) {
    match at {
        Some(a) => {
            h.update([1u8]);
            h.update([u8::from(a.enabled)]);
            h.update(a.data_transfer_obfuscation.to_le_bytes());
            feed_opt_str(h, a.default_sequence.as_deref());
            let len = u64::try_from(a.associations.len()).unwrap_or(u64::MAX);
            h.update(len.to_le_bytes());
            for assoc in &a.associations {
                feed_auto_type_assoc(h, assoc);
            }
            feed_xml_elements(h, &a.unknown_elements);
        }
        None => h.update([0u8]),
    }
}

fn feed_entry_string(h: &mut Sha256, es: &EntryString) {
    feed_str(h, &es.key);
    match &es.value {
        EntryValue::Plain(v) => {
            h.update([0u8]);
            feed_str(h, v);
        }
        EntryValue::Protected(v) => {
            h.update([1u8]);
            feed_str(h, v.expose_secret());
        }
    }
    let len = u64::try_from(es.extra_attributes.len()).unwrap_or(u64::MAX);
    h.update(len.to_le_bytes());
    for (k, v) in &es.extra_attributes {
        feed_str(h, k);
        feed_str(h, v);
    }
}

fn feed_binary_ref(h: &mut Sha256, br: &BinaryRef, pool: &BinaryPool) {
    feed_str(h, &br.key);
    if let Some(blob) = pool.get(br.ref_id) {
        h.update([1u8]);
        h.update([u8::from(blob.protected)]);
        h.update(blob.sha256);
    } else {
        h.update([0u8]);
        let id = u64::try_from(br.ref_id).unwrap_or(u64::MAX);
        h.update(id.to_le_bytes());
    }
}

/// Computes a deterministic SHA-256 digest of an entry's semantic content
/// (excluding `history`, `last_access_time`, `usage_count`, `location_changed`,
/// and `previous_parent_group`).
///
/// Binary references are hashed by their resolved blob content digest rather
/// than raw pool index so the digest is invariant to `BinaryPool` numbering.
#[must_use]
pub fn entry_content_digest(entry: &Entry, pool: &BinaryPool) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(entry.uuid.as_bytes());
    h.update(entry.icon_id.to_le_bytes());
    feed_opt_uuid(&mut h, entry.custom_icon_uuid);
    feed_str(&mut h, &entry.foreground_color);
    feed_str(&mut h, &entry.background_color);
    feed_str(&mut h, &entry.override_url);
    feed_str(&mut h, &entry.tags);
    feed_opt_bool(&mut h, entry.quality_check);
    h.update([u8::from(entry.times.expires)]);
    feed_opt_time(&mut h, entry.times.expiry_time);

    let slen = u64::try_from(entry.strings.len()).unwrap_or(u64::MAX);
    h.update(slen.to_le_bytes());
    for s in &entry.strings {
        feed_entry_string(&mut h, s);
    }

    let blen = u64::try_from(entry.binaries.len()).unwrap_or(u64::MAX);
    h.update(blen.to_le_bytes());
    for b in &entry.binaries {
        feed_binary_ref(&mut h, b, pool);
    }

    feed_auto_type(&mut h, entry.auto_type.as_ref());
    feed_custom_data(&mut h, &entry.custom_data);
    feed_xml_elements(&mut h, &entry.unknown_elements);
    h.finalize().into()
}

/// Returns `true` if two entries (whose `BinaryRef`s already point into the
/// same unified [`BinaryPool`]) have identical semantic content (ignoring
/// `history`, `last_access_time`, `usage_count`, `location_changed`, and
/// `previous_parent_group`).
#[must_use]
pub fn entry_content_eq(a: &Entry, b: &Entry) -> bool {
    a.uuid == b.uuid
        && a.icon_id == b.icon_id
        && a.custom_icon_uuid == b.custom_icon_uuid
        && a.foreground_color == b.foreground_color
        && a.background_color == b.background_color
        && a.override_url == b.override_url
        && a.tags == b.tags
        && a.quality_check == b.quality_check
        && a.times.expires == b.times.expires
        && a.times.expiry_time == b.times.expiry_time
        && a.strings == b.strings
        && a.binaries == b.binaries
        && a.auto_type == b.auto_type
        && a.custom_data == b.custom_data
        && a.unknown_elements == b.unknown_elements
}

/// Computes a deterministic SHA-256 digest of a group's scalar metadata fields
/// (excluding child entries/groups, `custom_data`, `unknown_elements`,
/// `last_access_time`, `usage_count`, `location_changed`, and
/// `previous_parent_group`).
#[must_use]
pub fn group_meta_digest(group: &Group) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(group.uuid.as_bytes());
    feed_str(&mut h, &group.name);
    feed_str(&mut h, &group.notes);
    h.update(group.icon_id.to_le_bytes());
    feed_opt_uuid(&mut h, group.custom_icon_uuid);
    h.update([u8::from(group.is_expanded)]);
    feed_str(&mut h, &group.default_auto_type_sequence);
    feed_opt_bool(&mut h, group.enable_auto_type);
    feed_opt_bool(&mut h, group.enable_searching);
    h.update(group.last_top_visible_entry.as_bytes());
    feed_opt_str(&mut h, group.tags.as_deref());
    h.update([u8::from(group.times.expires)]);
    feed_opt_time(&mut h, group.times.expiry_time);
    h.finalize().into()
}

/// Computes a deterministic SHA-256 digest of a [`CustomIcon`]'s payload and name.
#[must_use]
pub fn custom_icon_digest(icon: &CustomIcon) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(icon.uuid.as_bytes());
    feed_bytes(&mut h, &icon.data);
    feed_opt_str(&mut h, icon.name.as_deref());
    h.finalize().into()
}

/// Computes a deterministic SHA-256 digest of a [`CustomDataItem`]'s key and value.
#[must_use]
pub fn custom_data_item_digest(item: &CustomDataItem) -> [u8; 32] {
    let mut h = Sha256::new();
    feed_str(&mut h, &item.key);
    feed_str(&mut h, &item.value);
    h.finalize().into()
}
