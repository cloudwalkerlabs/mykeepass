//! KDBX 3.1 / 4.0 / 4.1 outer header and KDBX 4 inner header codecs.

use zeroize::Zeroizing;

use crate::crypto::{Cipher, InnerStreamId, KdfConfig};
use crate::error::KdbxError;
use crate::variant_dict::VariantDictionary;

/// Primary KDBX signature (`0x9AA2D903` LE).
pub const KDBX_SIG1: u32 = 0x9AA2_D903;
/// Secondary KDBX signature (`0xB54BFB67` LE).
pub const KDBX_SIG2: u32 = 0xB54B_FB67;

const END_OF_HEADER_MARKER: [u8; 4] = [0x0D, 0x0A, 0x0D, 0x0A];

// Outer header field IDs
const OUTER_END: u8 = 0;
const OUTER_COMMENT: u8 = 1;
const OUTER_CIPHER_ID: u8 = 2;
const OUTER_COMPRESSION_FLAGS: u8 = 3;
const OUTER_MASTER_SEED: u8 = 4;
const OUTER_TRANSFORM_SEED: u8 = 5; // KDBX 3.1
const OUTER_TRANSFORM_ROUNDS: u8 = 6; // KDBX 3.1
const OUTER_ENCRYPTION_IV: u8 = 7;
const OUTER_PROTECTED_STREAM_KEY: u8 = 8; // KDBX 3.1
const OUTER_STREAM_START_BYTES: u8 = 9; // KDBX 3.1
const OUTER_INNER_RANDOM_STREAM_ID: u8 = 10; // KDBX 3.1
const OUTER_KDF_PARAMETERS: u8 = 11; // KDBX 4
const OUTER_PUBLIC_CUSTOM_DATA: u8 = 12; // KDBX 4

// Inner header field IDs (KDBX 4)
const INNER_END: u8 = 0;
const INNER_STREAM_ID: u8 = 1;
const INNER_STREAM_KEY: u8 = 2;
const INNER_BINARY: u8 = 3;

/// Supported KDBX format versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatVersion {
    /// KDBX 3.1 (read-only + safe upgrade path to 4.1).
    V3_1,
    /// KDBX 4.0 (lossless read/write).
    V4_0,
    /// KDBX 4.1 (lossless read/write).
    V4_1,
}

impl FormatVersion {
    /// Returns `(major, minor)` format numbers.
    #[must_use]
    pub const fn as_tuple(self) -> (u16, u16) {
        match self {
            Self::V3_1 => (3, 1),
            Self::V4_0 => (4, 0),
            Self::V4_1 => (4, 1),
        }
    }

    /// Parses `(major, minor)` into a supported [`FormatVersion`].
    ///
    /// # Errors
    /// Returns [`KdbxError::UnsupportedVersion`] if the version is unsupported.
    pub const fn from_tuple(major: u16, minor: u16) -> Result<Self, KdbxError> {
        match (major, minor) {
            (3, 0 | 1) => Ok(Self::V3_1),
            (4, 0) => Ok(Self::V4_0),
            (4, 1) => Ok(Self::V4_1),
            _ => Err(KdbxError::UnsupportedVersion(major, minor)),
        }
    }
}

/// Payload compression algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// No compression (`0`).
    None,
    /// `GZip` compression (`1`).
    GZip,
}

impl Compression {
    /// Parses compression flags from a `u32`.
    ///
    /// # Errors
    /// Returns [`KdbxError::UnsupportedCompression`] if unrecognized.
    pub const fn from_u32(value: u32) -> Result<Self, KdbxError> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::GZip),
            other => Err(KdbxError::UnsupportedCompression(other)),
        }
    }

    /// Returns the numeric KDBX flag value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::GZip => 1,
        }
    }
}

/// An unrecognized outer or inner header TLV field preserved losslessly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownHeaderField {
    /// Raw field ID byte.
    pub id: u8,
    /// Raw field payload bytes.
    pub data: Vec<u8>,
}

/// Parsed outer header common to KDBX 3.1, 4.0, and 4.1.
#[derive(Debug, Clone)]
pub struct OuterHeader {
    /// KDBX format version.
    pub version: FormatVersion,
    /// Optional header comment.
    pub comment: Option<Vec<u8>>,
    /// Outer encryption cipher.
    pub cipher: Cipher,
    /// Payload compression algorithm.
    pub compression: Compression,
    /// 32-byte master seed.
    pub master_seed: Vec<u8>,
    /// Cipher IV / nonce.
    pub encryption_iv: Vec<u8>,
    /// Parsed KDF configuration.
    pub kdf: KdfConfig,
    /// Raw KDBX 4 `KdfParameters` dictionary (preserves any extra keys).
    pub kdf_parameters_raw: Option<VariantDictionary>,
    /// Optional KDBX 4 `PublicCustomData` dictionary.
    pub public_custom_data: Option<VariantDictionary>,
    /// KDBX 3.1 protected stream key (moved to inner header in KDBX 4).
    pub v3_protected_stream_key: Option<Zeroizing<Vec<u8>>>,
    /// KDBX 3.1 stream start verification bytes.
    pub v3_stream_start_bytes: Option<Vec<u8>>,
    /// KDBX 3.1 inner random stream ID.
    pub v3_inner_stream_id: Option<InnerStreamId>,
    /// Any unrecognized outer header fields preserved losslessly.
    pub unknown_fields: Vec<UnknownHeaderField>,
}

/// A raw binary attachment entry stored inside the KDBX 4 inner header.
#[derive(Clone)]
pub struct InnerHeaderBinary {
    /// `true` if the `0x01` memory-protection flag is set.
    pub protected: bool,
    /// Raw binary bytes (zeroized on drop).
    pub data: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for InnerHeaderBinary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InnerHeaderBinary")
            .field("protected", &self.protected)
            .field("len", &self.data.len())
            .finish()
    }
}

/// Parsed KDBX 4 inner header.
#[derive(Debug)]
pub struct InnerHeader {
    /// Inner random stream algorithm ID.
    pub stream_id: InnerStreamId,
    /// Inner random stream key (zeroized on drop).
    pub stream_key: Zeroizing<Vec<u8>>,
    /// Indexed binary attachments (`Ref="0"`, `Ref="1"`, ...).
    pub binaries: Vec<InnerHeaderBinary>,
    /// Any unrecognized inner header fields preserved losslessly.
    pub unknown_fields: Vec<UnknownHeaderField>,
}

/// Parses the KDBX outer header and returns `(OuterHeader, byte_offset_after_header)`.
///
/// # Errors
/// Returns [`KdbxError`] if signatures, version, or required fields are invalid or missing.
#[allow(clippy::too_many_lines)]
pub fn parse_outer_header(data: &[u8]) -> Result<(OuterHeader, usize), KdbxError> {
    if data.len() < 12 {
        return Err(KdbxError::InvalidSignature);
    }
    let sig1 = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let sig2 = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    if sig1 != KDBX_SIG1 || sig2 != KDBX_SIG2 {
        return Err(KdbxError::InvalidSignature);
    }

    let minor = u16::from_le_bytes([data[8], data[9]]);
    let major = u16::from_le_bytes([data[10], data[11]]);
    let version = FormatVersion::from_tuple(major, minor)?;

    let is_v4 = matches!(version, FormatVersion::V4_0 | FormatVersion::V4_1);
    let mut pos = 12;

    let mut comment = None;
    let mut cipher = None;
    let mut compression = None;
    let mut master_seed = None;
    let mut transform_seed: Option<[u8; 32]> = None;
    let mut transform_rounds: Option<u64> = None;
    let mut encryption_iv = None;
    let mut v3_protected_stream_key = None;
    let mut v3_stream_start_bytes = None;
    let mut v3_inner_stream_id = None;
    let mut kdf_parameters_raw = None;
    let mut public_custom_data = None;
    let mut unknown_fields = Vec::new();

    loop {
        if pos >= data.len() {
            return Err(KdbxError::MalformedHeader(
                "unexpected EOF inside KDBX outer header".into(),
            ));
        }
        let field_id = data[pos];
        pos += 1;

        let field_len = if is_v4 {
            if pos + 4 > data.len() {
                return Err(KdbxError::MalformedHeader(
                    "truncated KDBX 4 outer header field length".into(),
                ));
            }
            let len = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                as usize;
            pos += 4;
            len
        } else {
            if pos + 2 > data.len() {
                return Err(KdbxError::MalformedHeader(
                    "truncated KDBX 3.1 outer header field length".into(),
                ));
            }
            let len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            len
        };

        if pos + field_len > data.len() {
            return Err(KdbxError::MalformedHeader(format!(
                "truncated outer header field {field_id}"
            )));
        }
        let value = &data[pos..pos + field_len];
        pos += field_len;

        match field_id {
            OUTER_END => break,
            OUTER_COMMENT => comment = Some(value.to_vec()),
            OUTER_CIPHER_ID => cipher = Some(Cipher::from_uuid_bytes(value)?),
            OUTER_COMPRESSION_FLAGS => {
                let arr: [u8; 4] = value.try_into().map_err(|_| {
                    KdbxError::MalformedHeader("CompressionFlags must be 4 bytes".into())
                })?;
                compression = Some(Compression::from_u32(u32::from_le_bytes(arr))?);
            }
            OUTER_MASTER_SEED => master_seed = Some(value.to_vec()),
            OUTER_TRANSFORM_SEED => {
                let arr: [u8; 32] = value.try_into().map_err(|_| {
                    KdbxError::MalformedHeader("TransformSeed must be 32 bytes".into())
                })?;
                transform_seed = Some(arr);
            }
            OUTER_TRANSFORM_ROUNDS => {
                let arr: [u8; 8] = value.try_into().map_err(|_| {
                    KdbxError::MalformedHeader("TransformRounds must be 8 bytes".into())
                })?;
                transform_rounds = Some(u64::from_le_bytes(arr));
            }
            OUTER_ENCRYPTION_IV => encryption_iv = Some(value.to_vec()),
            OUTER_PROTECTED_STREAM_KEY => {
                v3_protected_stream_key = Some(Zeroizing::new(value.to_vec()));
            }
            OUTER_STREAM_START_BYTES => v3_stream_start_bytes = Some(value.to_vec()),
            OUTER_INNER_RANDOM_STREAM_ID => {
                let arr: [u8; 4] = value.try_into().map_err(|_| {
                    KdbxError::MalformedHeader("InnerRandomStreamID must be 4 bytes".into())
                })?;
                v3_inner_stream_id = Some(InnerStreamId::from_u32(u32::from_le_bytes(arr))?);
            }
            OUTER_KDF_PARAMETERS => {
                kdf_parameters_raw = Some(VariantDictionary::decode(value)?);
            }
            OUTER_PUBLIC_CUSTOM_DATA => {
                public_custom_data = Some(VariantDictionary::decode(value)?);
            }
            other => {
                unknown_fields.push(UnknownHeaderField {
                    id: other,
                    data: value.to_vec(),
                });
            }
        }
    }

    let cipher = cipher.ok_or(KdbxError::MissingHeaderField("CipherID"))?;
    let compression = compression.ok_or(KdbxError::MissingHeaderField("CompressionFlags"))?;
    let master_seed = master_seed.ok_or(KdbxError::MissingHeaderField("MasterSeed"))?;
    let encryption_iv = encryption_iv.ok_or(KdbxError::MissingHeaderField("EncryptionIV"))?;

    let kdf = if is_v4 {
        let dict = kdf_parameters_raw
            .as_ref()
            .ok_or(KdbxError::MissingHeaderField("KdfParameters"))?;
        KdfConfig::from_variant_dict(dict)?
    } else {
        let seed = transform_seed.ok_or(KdbxError::MissingHeaderField("TransformSeed"))?;
        let rounds = transform_rounds.ok_or(KdbxError::MissingHeaderField("TransformRounds"))?;
        KdfConfig::Aes { seed, rounds }
    };

    Ok((
        OuterHeader {
            version,
            comment,
            cipher,
            compression,
            master_seed,
            encryption_iv,
            kdf,
            kdf_parameters_raw,
            public_custom_data,
            v3_protected_stream_key,
            v3_stream_start_bytes,
            v3_inner_stream_id,
            unknown_fields,
        },
        pos,
    ))
}

/// Serializes a KDBX 4.0 or 4.1 outer header.
///
/// # Errors
/// Returns [`KdbxError::UnsupportedVersion`] if `header.version` is not 4.0 or 4.1,
/// or [`KdbxError::MalformedHeader`] if any field exceeds `u32::MAX` bytes.
pub fn write_v4_outer_header(header: &OuterHeader) -> Result<Vec<u8>, KdbxError> {
    let (major, minor) = header.version.as_tuple();
    if major != 4 {
        return Err(KdbxError::UnsupportedVersion(major, minor));
    }

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&KDBX_SIG1.to_le_bytes());
    out.extend_from_slice(&KDBX_SIG2.to_le_bytes());
    out.extend_from_slice(&minor.to_le_bytes());
    out.extend_from_slice(&major.to_le_bytes());

    if let Some(comment) = &header.comment {
        write_v4_tlv(&mut out, OUTER_COMMENT, comment)?;
    }
    write_v4_tlv(&mut out, OUTER_CIPHER_ID, header.cipher.uuid().as_bytes())?;
    write_v4_tlv(
        &mut out,
        OUTER_COMPRESSION_FLAGS,
        &header.compression.as_u32().to_le_bytes(),
    )?;
    write_v4_tlv(&mut out, OUTER_MASTER_SEED, &header.master_seed)?;
    write_v4_tlv(&mut out, OUTER_ENCRYPTION_IV, &header.encryption_iv)?;

    let kdf_dict = header
        .kdf
        .to_variant_dict(header.kdf_parameters_raw.as_ref());
    let kdf_bytes = kdf_dict.encode()?;
    write_v4_tlv(&mut out, OUTER_KDF_PARAMETERS, &kdf_bytes)?;

    if let Some(pcd) = &header.public_custom_data
        && !pcd.is_empty()
    {
        let pcd_bytes = pcd.encode()?;
        write_v4_tlv(&mut out, OUTER_PUBLIC_CUSTOM_DATA, &pcd_bytes)?;
    }

    for unknown in &header.unknown_fields {
        write_v4_tlv(&mut out, unknown.id, &unknown.data)?;
    }

    write_v4_tlv(&mut out, OUTER_END, &END_OF_HEADER_MARKER)?;
    Ok(out)
}

/// Parses a KDBX 4 inner header from the decrypted & decompressed stream.
///
/// Returns `(InnerHeader, byte_offset_where_xml_begins)`.
///
/// # Errors
/// Returns [`KdbxError`] if the inner header is truncated or missing required fields.
pub fn parse_v4_inner_header(data: &[u8]) -> Result<(InnerHeader, usize), KdbxError> {
    let mut pos = 0;
    let mut stream_id = None;
    let mut stream_key = None;
    let mut binaries = Vec::new();
    let mut unknown_fields = Vec::new();

    loop {
        if pos + 5 > data.len() {
            return Err(KdbxError::MalformedHeader(
                "truncated KDBX 4 inner header".into(),
            ));
        }
        let field_id = data[pos];
        pos += 1;
        let field_len =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;

        if pos + field_len > data.len() {
            return Err(KdbxError::MalformedHeader(format!(
                "truncated inner header field {field_id}"
            )));
        }
        let value = &data[pos..pos + field_len];
        pos += field_len;

        match field_id {
            INNER_END => break,
            INNER_STREAM_ID => {
                let arr: [u8; 4] = value.try_into().map_err(|_| {
                    KdbxError::MalformedHeader("InnerRandomStreamID must be 4 bytes".into())
                })?;
                stream_id = Some(InnerStreamId::from_u32(u32::from_le_bytes(arr))?);
            }
            INNER_STREAM_KEY => {
                stream_key = Some(Zeroizing::new(value.to_vec()));
            }
            INNER_BINARY => {
                if value.is_empty() {
                    return Err(KdbxError::MalformedHeader(
                        "inner header Binary entry missing flags byte".into(),
                    ));
                }
                let protected = (value[0] & 0x01) != 0;
                binaries.push(InnerHeaderBinary {
                    protected,
                    data: Zeroizing::new(value[1..].to_vec()),
                });
            }
            other => {
                unknown_fields.push(UnknownHeaderField {
                    id: other,
                    data: value.to_vec(),
                });
            }
        }
    }

    let stream_id = stream_id.ok_or(KdbxError::MissingHeaderField("InnerRandomStreamID"))?;
    let stream_key = stream_key.unwrap_or_else(|| Zeroizing::new(Vec::new()));

    Ok((
        InnerHeader {
            stream_id,
            stream_key,
            binaries,
            unknown_fields,
        },
        pos,
    ))
}

/// Serializes a KDBX 4 inner header into bytes.
///
/// # Errors
/// Returns [`KdbxError::MalformedHeader`] if any field exceeds `u32::MAX` bytes.
pub fn write_v4_inner_header(header: &InnerHeader) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let mut out = Zeroizing::new(Vec::with_capacity(128));
    write_v4_tlv(
        &mut out,
        INNER_STREAM_ID,
        &header.stream_id.as_u32().to_le_bytes(),
    )?;
    write_v4_tlv(&mut out, INNER_STREAM_KEY, &header.stream_key)?;

    for bin in &header.binaries {
        let len = u32::try_from(bin.data.len() + 1).map_err(|_| {
            KdbxError::MalformedHeader("inner header binary exceeds u32::MAX".into())
        })?;
        out.push(INNER_BINARY);
        out.extend_from_slice(&len.to_le_bytes());
        out.push(u8::from(bin.protected));
        out.extend_from_slice(&bin.data);
    }

    for unknown in &header.unknown_fields {
        write_v4_tlv(&mut out, unknown.id, &unknown.data)?;
    }

    write_v4_tlv(&mut out, INNER_END, &[])?;
    Ok(out)
}

fn write_v4_tlv(out: &mut Vec<u8>, id: u8, data: &[u8]) -> Result<(), KdbxError> {
    let len = u32::try_from(data.len())
        .map_err(|_| KdbxError::MalformedHeader(format!("header field {id} exceeds u32::MAX")))?;
    out.push(id);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}
