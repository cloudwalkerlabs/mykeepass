//! Minimal standalone Native Messaging proxy binary (`mykeepass-proxy`).
//!
//! Bridges 4-byte native-endian length-prefixed JSON on `stdin`/`stdout` to
//! `mykeepass` over user-private local IPC (`interprocess`). Kept free of GUI
//! dependencies.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use interprocess::local_socket::prelude::*;
use interprocess::local_socket::{GenericFilePath, Stream};

/// Resolved application version string (`MYKEEPASS_VERSION` or `git describe`).
pub const VERSION: &str = env!("MYKEEPASS_APP_VERSION");

/// Maximum allowed Native Messaging frame size (4 MiB).
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run(&args)
}

fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("mykeepass-proxy {VERSION}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("mykeepass-proxy {VERSION}");
        println!("Browser Native Messaging proxy for MyKeePass.");
        println!("Usage: mykeepass-proxy [--socket <path>] [--version] [--help]");
        return ExitCode::SUCCESS;
    }

    let socket_path = resolve_socket_path(args);
    match relay_stdio_to_socket(&socket_path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mykeepass-proxy: {err}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_socket_path(args: &[String]) -> PathBuf {
    for pair in args.windows(2) {
        if pair[0] == "--socket" && !pair[1].is_empty() {
            return PathBuf::from(&pair[1]);
        }
    }
    if let Ok(env_path) = std::env::var("MYKEEPASS_BROWSER_SOCKET")
        && !env_path.is_empty()
    {
        return PathBuf::from(env_path);
    }
    default_socket_path()
}

fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR")
            && !runtime.is_empty()
        {
            return PathBuf::from(runtime)
                .join("mykeepass-browser")
                .join("browser.sock");
        }
        let uid = rustix::process::geteuid().as_raw();
        std::env::temp_dir()
            .join(format!("mkp-browser-{uid}"))
            .join("browser.sock")
    }
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_owned());
        PathBuf::from(format!(r"\\.\pipe\mykeepass-browser-{user}"))
    }
}

fn relay_stdio_to_socket(socket_path: &Path) -> io::Result<()> {
    let name = socket_path
        .as_os_str()
        .to_fs_name::<GenericFilePath>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let stream = Arc::new(Stream::connect(name)?);
    let (finished, completion) = std::sync::mpsc::channel();

    let reader_stream = Arc::clone(&stream);
    let reader_finished = finished.clone();
    thread::spawn(move || {
        let result = relay_frames(&mut reader_stream.as_ref(), &mut io::stdout().lock());
        let _ = reader_finished.send(result);
    });
    thread::spawn(move || {
        let result = relay_frames(&mut io::stdin().lock(), &mut stream.as_ref());
        let _ = finished.send(result);
    });

    // Either endpoint closing ends the Native Messaging process. The opposite
    // direction may be blocked in an OS read and is torn down at process exit.
    completion.recv().map_err(io::Error::other)?
}

fn relay_frames(reader: &mut impl Read, writer: &mut impl Write) -> io::Result<()> {
    while let Some(frame) = read_frame(reader)? {
        write_frame(writer, &frame)?;
    }
    Ok(())
}

fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame too large: {}", payload.len()),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
    writer.write_all(&len.to_ne_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_succeeds() {
        let code = run(&["--version".to_owned()]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_ne!(VERSION, "");
    }

    #[test]
    fn frame_round_trip_and_eof() -> io::Result<()> {
        let mut buf = Vec::new();
        let msg = br#"{"action":"change-public-keys"}"#;
        write_frame(&mut buf, msg)?;

        let mut cursor = io::Cursor::new(buf);
        let decoded = read_frame(&mut cursor)?;
        assert_eq!(decoded.as_deref(), Some(msg.as_slice()));
        assert_eq!(read_frame(&mut cursor)?, None);
        Ok(())
    }

    #[test]
    fn oversized_frame_is_rejected() {
        let bogus_len = u32::try_from(MAX_FRAME_BYTES + 1).unwrap_or(u32::MAX);
        let mut cursor = io::Cursor::new(bogus_len.to_ne_bytes().to_vec());
        assert!(read_frame(&mut cursor).is_err());
    }
}
