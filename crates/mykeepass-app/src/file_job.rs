//! Captured file-dialog targets, cancellation and worker completion barriers.

use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::watch;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileJobKind {
    Import,
    Export,
    Keyfile,
}

/// Opaque identity capturing the vault session and entry when a dialog opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileJobToken {
    id: u64,
    generation: u64,
    pub(crate) entry: Option<Uuid>,
    pub(crate) kind: FileJobKind,
}

/// Worker outcomes contain metadata only, never keyfile or attachment contents.
#[derive(Debug, Clone)]
pub enum FileJobOutcome {
    /// Cancelled before committing a mutation or starting a write.
    Cancelled,
    /// Attachment mutation succeeded; save may have failed or been skipped for KDBX 3.1.
    Imported {
        /// Name attached to the captured entry.
        name: String,
        /// Whether persistence succeeded; false means a legacy vault remains unsaved.
        saved: Result<bool, String>,
    },
    /// Attachment exported to the selected destination.
    Exported {
        /// Attachment name.
        name: String,
        /// Destination path.
        path: PathBuf,
    },
    /// Generated keyfile was written successfully.
    KeyfileGenerated(PathBuf),
}

type Completion = Option<Result<(), String>>;
pub(crate) type FileBarrier = watch::Receiver<Completion>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Picker,
    Execute,
}

struct ActiveJob {
    token: FileJobToken,
    stage: Stage,
    cancelled: Arc<AtomicBool>,
    barrier: Option<FileBarrier>,
}

#[derive(Default)]
pub(crate) struct FileJobs {
    generation: u64,
    next_id: u64,
    active: Option<ActiveJob>,
}

impl FileJobs {
    pub(crate) fn token(&self) -> Option<FileJobToken> {
        self.active.as_ref().map(|job| job.token)
    }

    pub(crate) fn keyfile_pending(&self) -> bool {
        self.token().is_some_and(|token| {
            token.kind == FileJobKind::Keyfile && token.generation == self.generation
        })
    }

    pub(crate) fn begin(&mut self, kind: FileJobKind, entry: Option<Uuid>) -> Option<FileJobToken> {
        if self.active.is_some() {
            return None;
        }
        self.next_id = self.next_id.wrapping_add(1);
        let token = FileJobToken {
            id: self.next_id,
            generation: self.generation,
            entry,
            kind,
        };
        self.active = Some(ActiveJob {
            token,
            stage: Stage::Picker,
            cancelled: Arc::new(AtomicBool::new(false)),
            barrier: None,
        });
        Some(token)
    }

    pub(crate) fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(job) = &self.active {
            job.cancelled.store(true, Ordering::Release);
        }
        // Keep the slot until the outstanding picker/read/write returns. Native
        // operations cannot necessarily be aborted; never grow a worker queue.
    }

    pub(crate) fn invalidate_keyfile(&mut self) {
        if self
            .token()
            .is_some_and(|token| token.kind == FileJobKind::Keyfile)
        {
            self.invalidate();
        }
    }

    pub(crate) fn accept_picker(&mut self, token: FileJobToken) -> bool {
        if self.token() != Some(token) {
            return false;
        }
        let Some(job) = &mut self.active else {
            return false;
        };
        if job.stage != Stage::Picker {
            return false;
        }
        if token.generation != self.generation {
            self.active = None;
            return false;
        }
        job.stage = Stage::Execute;
        true
    }

    pub(crate) fn cancellation(&self) -> Option<Arc<AtomicBool>> {
        self.active.as_ref().map(|job| Arc::clone(&job.cancelled))
    }

    pub(crate) fn track_completion(&mut self) -> watch::Sender<Completion> {
        let (sender, receiver) = watch::channel(None);
        if let Some(job) = &mut self.active {
            job.barrier = Some(receiver);
        }
        sender
    }

    pub(crate) fn barrier(&self) -> Option<FileBarrier> {
        self.active.as_ref().and_then(|job| job.barrier.clone())
    }

    pub(crate) fn finish(&mut self, token: FileJobToken) -> bool {
        if self.token() != Some(token) {
            return false;
        }
        self.active = None;
        token.generation == self.generation
    }
}

pub(crate) fn signal_completion(
    sender: &watch::Sender<Completion>,
    result: &Result<FileJobOutcome, String>,
) {
    let completion = match result {
        Ok(FileJobOutcome::Imported {
            saved: Err(error), ..
        })
        | Err(error) => Err(error.clone()),
        _ => Ok(()),
    };
    let _ = sender.send(Some(completion));
}

pub(crate) async fn wait_for_file_job(mut barrier: FileBarrier) -> Result<(), String> {
    let _ = barrier.wait_for(Option::is_some).await;
    barrier
        .borrow()
        .clone()
        .unwrap_or_else(|| Err("File task ended without a result".into()))
}
