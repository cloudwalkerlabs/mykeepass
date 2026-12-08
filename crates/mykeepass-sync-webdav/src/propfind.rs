//! Pure-Rust WebDAV `PROPFIND` XML request builder and `207 Multi-Status`
//! response parser built on `quick-xml`.

use jiff::Timestamp;
use mykeepass_sync::{RemoteMetadata, SyncError};
use quick_xml::Reader;
use quick_xml::events::Event;

/// Standard RFC 4918 `PROPFIND` request body querying ETag, last-modified, and content length.
pub const PROPFIND_STAT_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:getetag/>
    <d:getlastmodified/>
    <d:getcontentlength/>
  </d:prop>
</d:propfind>"#;

#[derive(Default)]
struct PropstatState {
    in_propstat: bool,
    in_prop: bool,
    status_ok: bool,
    meta: RemoteMetadata,
}

impl PropstatState {
    fn reset(&mut self) {
        self.in_propstat = true;
        self.in_prop = false;
        self.status_ok = false;
        self.meta = RemoteMetadata::default();
    }

    fn apply_if_ok(&mut self, target: &mut RemoteMetadata) {
        if self.status_ok {
            if self.meta.etag.is_some() {
                target.etag = self.meta.etag.take();
            }
            if self.meta.last_modified.is_some() {
                target.last_modified = self.meta.last_modified.take();
            }
            if self.meta.content_length.is_some() {
                target.content_length = self.meta.content_length.take();
            }
        }
        self.in_propstat = false;
        self.in_prop = false;
    }
}

/// Parses a WebDAV `207 Multi-Status` XML response into [`RemoteMetadata`].
///
/// Namespace prefixes (`d:`, `D:`, `DAV:`, or default `xmlns="DAV:"`) are handled
/// agnostically by matching XML local names. Only properties inside a `<propstat>`
/// with an HTTP `200` status line are accepted.
///
/// # Errors
/// Returns [`SyncError::Protocol`] if the XML is malformed or contains no `<response>`.
pub fn parse_propfind_stat(xml: &[u8]) -> Result<RemoteMetadata, SyncError> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);

    let mut in_response = false;
    let mut found_response = false;
    let mut current_tag: Option<String> = None;
    let mut propstat = PropstatState::default();
    let mut final_meta = RemoteMetadata::default();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let local = local_name_string(e.local_name().as_ref());
                match local.as_str() {
                    "response" if !found_response => {
                        in_response = true;
                        found_response = true;
                    }
                    "propstat" if in_response => propstat.reset(),
                    "prop" if propstat.in_propstat => propstat.in_prop = true,
                    "status" if propstat.in_propstat && !propstat.in_prop => {
                        current_tag = Some("status".to_owned());
                    }
                    "getetag" | "getlastmodified" | "getcontentlength" if propstat.in_prop => {
                        current_tag = Some(local);
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                if let Some(tag) = &current_tag {
                    let text = e.decode().map_err(|err| {
                        SyncError::Protocol(format!("invalid UTF-8 in XML: {err}"))
                    })?;
                    record_prop_text(tag, text.trim(), &mut propstat);
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name_string(e.local_name().as_ref());
                match local.as_str() {
                    "response" if in_response => break,
                    "propstat" if propstat.in_propstat => {
                        propstat.apply_if_ok(&mut final_meta);
                        current_tag = None;
                    }
                    "prop" if propstat.in_prop => {
                        propstat.in_prop = false;
                        current_tag = None;
                    }
                    "status" | "getetag" | "getlastmodified" | "getcontentlength" => {
                        current_tag = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                return Err(SyncError::Protocol(
                    "failed to parse WebDAV PROPFIND XML".into(),
                ));
            }
            _ => {}
        }
        buf.clear();
    }

    if !found_response {
        return Err(SyncError::Protocol(
            "WebDAV 207 Multi-Status response missing <response> element".into(),
        ));
    }

    Ok(final_meta)
}

fn record_prop_text(tag: &str, text: &str, propstat: &mut PropstatState) {
    match tag {
        "status" => propstat.status_ok = is_http_200_status(text),
        "getetag" if !text.is_empty() => propstat.meta.etag = Some(text.to_owned()),
        "getlastmodified" if !text.is_empty() => {
            propstat.meta.last_modified = parse_http_date(text);
        }
        "getcontentlength" if !text.is_empty() => {
            propstat.meta.content_length = text.parse::<u64>().ok();
        }
        _ => {}
    }
}

/// Parses an HTTP-date string (RFC 7231 / RFC 2822 / RFC 3339) into a UTC [`Timestamp`].
#[must_use]
pub fn parse_http_date(raw: &str) -> Option<Timestamp> {
    let trimmed = raw.trim();
    jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(trimmed)
        .or_else(|_| trimmed.parse())
        .ok()
}

fn local_name_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_ascii_lowercase()
}

fn is_http_200_status(status_line: &str) -> bool {
    // e.g. "HTTP/1.1 200 OK" or "HTTP/2 200"
    status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_dates_and_rfc3339_offsets() -> Result<(), jiff::Error> {
        let expected = Some("1994-11-06T08:49:37Z".parse::<Timestamp>()?);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), expected);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 10:49:37 +0200"), expected);
        assert_eq!(parse_http_date("1994-11-06T10:49:37+02:00"), expected);
        assert_eq!(parse_http_date("invalid"), None);
        Ok(())
    }

    #[test]
    fn parses_nextcloud_style_multistatus_and_ignores_404_propstat() -> Result<(), SyncError> {
        let xml = br#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns">
  <d:response>
    <d:href>/remote.php/dav/files/alice/vault.kdbx</d:href>
    <d:propstat>
      <d:prop>
        <d:getetag>"abc123def456"</d:getetag>
        <d:getlastmodified>Tue, 01 Dec 2026 09:00:00 GMT</d:getlastmodified>
        <d:getcontentlength>4096</d:getcontentlength>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
    <d:propstat>
      <d:prop>
        <d:getetag>"should-be-ignored"</d:getetag>
      </d:prop>
      <d:status>HTTP/1.1 404 Not Found</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#;

        let meta = parse_propfind_stat(xml)?;
        assert_eq!(meta.etag.as_deref(), Some("\"abc123def456\""));
        assert_eq!(meta.content_length, Some(4096));
        assert!(meta.last_modified.is_some());
        Ok(())
    }

    #[test]
    fn parses_default_namespace_synology_style_multistatus() -> Result<(), SyncError> {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<multistatus xmlns="DAV:">
  <response>
    <href>/vault.kdbx</href>
    <propstat>
      <status>HTTP/1.1 200 OK</status>
      <prop>
        <getetag>W/"77-99"</getetag>
        <getcontentlength>12345</getcontentlength>
      </prop>
    </propstat>
  </response>
</multistatus>"#;

        let meta = parse_propfind_stat(xml)?;
        assert_eq!(meta.etag.as_deref(), Some("W/\"77-99\""));
        assert_eq!(meta.content_length, Some(12345));
        assert!(meta.last_modified.is_none());
        Ok(())
    }

    #[test]
    fn rejects_empty_multistatus_without_response() {
        let xml = br#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"/>"#;
        assert!(matches!(
            parse_propfind_stat(xml),
            Err(SyncError::Protocol(_))
        ));
    }
}
