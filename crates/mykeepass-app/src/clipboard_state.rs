//! Cached clipboard metadata and bounded requests for the native worker.

use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::Task;
use mykeepass_platform_desktop::{
    ClipboardBackend, ClipboardEvent, ClipboardOutcome, ClipboardService, ClipboardSession,
    ClipboardSnapshot, ClipboardUpdate,
};
use secrecy::SecretString;
use tokio::sync::watch;

use crate::Message;

pub(crate) type ClipboardBarrier = watch::Receiver<Option<Result<ClipboardUpdate, String>>>;

pub(crate) enum ClipboardAction {
    Copy {
        label: String,
        ttl: Option<Duration>,
    },
    ManualClear,
    LockClear,
}

struct Operation {
    id: u64,
    generation: u64,
    action: ClipboardAction,
}
struct ClearOperation {
    operation: Operation,
    completion: ClipboardBarrier,
}

/// UI projection of clipboard state. Rendering reads only cached metadata.
pub struct ClipboardState {
    service: ClipboardService,
    session: ClipboardSession,
    generation: u64,
    next_id: u64,
    copy: Option<Operation>,
    clear: Option<ClearOperation>,
    snapshot: ClipboardSnapshot,
    sequence: u64,
    needs_clear: bool,
}

impl ClipboardState {
    /// Starts a lazy native clipboard worker with the supplied backend.
    #[must_use]
    pub fn new(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self {
            service: ClipboardService::new(backend),
            session: ClipboardSession::default(),
            generation: 0,
            next_id: 0,
            copy: None,
            clear: None,
            snapshot: ClipboardSnapshot::default(),
            sequence: 0,
            needs_clear: false,
        }
    }

    /// Returns the cached countdown without IPC or worker locks.
    #[must_use]
    pub fn active_countdown(&self, now: Instant) -> Option<(&str, u64)> {
        self.snapshot.countdown.as_ref().map(|(label, deadline)| {
            (
                label.as_str(),
                deadline.saturating_duration_since(now).as_secs(),
            )
        })
    }

    pub(crate) fn new_session(&mut self) {
        self.session.revoke();
        self.session = ClipboardSession::default();
        self.generation = self.generation.wrapping_add(1);
    }

    fn operation(&mut self, action: ClipboardAction) -> Operation {
        self.next_id = self.next_id.wrapping_add(1);
        Operation {
            id: self.next_id,
            generation: self.generation,
            action,
        }
    }

    pub(crate) fn copy(
        &mut self,
        label: String,
        value: SecretString,
        ttl: Option<Duration>,
    ) -> Option<Task<Message>> {
        if self.copy.is_some() || self.clear.is_some() {
            return None;
        }
        let operation = self.operation(ClipboardAction::Copy {
            label: label.clone(),
            ttl,
        });
        let id = operation.id;
        self.copy = Some(operation);
        self.needs_clear = true;
        let service = self.service.clone();
        let session = self.session.clone();
        Some(Task::perform(
            async move {
                service
                    .copy(session, label, value, ttl)
                    .await
                    .map_err(|e| e.to_string())
            },
            move |result| Message::ClipboardCompleted(id, result),
        ))
    }

    pub(crate) fn clear(
        &mut self,
        locking: bool,
    ) -> (Option<Task<Message>>, Option<ClipboardBarrier>) {
        self.session.revoke();
        self.generation = self.generation.wrapping_add(1);
        self.snapshot = ClipboardSnapshot::default();
        if !locking {
            self.session = ClipboardSession::default();
        }
        let action = if locking {
            ClipboardAction::LockClear
        } else {
            ClipboardAction::ManualClear
        };
        if let Some(clear) = &mut self.clear {
            clear.operation.generation = self.generation;
            clear.operation.action = action;
            return (None, Some(clear.completion.clone()));
        }
        if !self.needs_clear && self.copy.is_none() {
            return (None, None);
        }
        let operation = self.operation(action);
        let id = operation.id;
        let (finished, completion) = watch::channel(None);
        self.clear = Some(ClearOperation {
            operation,
            completion: completion.clone(),
        });
        let service = self.service.clone();
        let task = Task::perform(
            async move {
                let result = service.clear().await.map_err(|e| e.to_string());
                let _ = finished.send(Some(result.clone()));
                result
            },
            move |result| Message::ClipboardCompleted(id, result),
        );
        (Some(task), Some(completion))
    }

    pub(crate) fn apply_update(&mut self, update: &ClipboardUpdate) {
        if update.sequence <= self.sequence {
            return;
        }
        self.sequence = update.sequence;
        self.snapshot = update.snapshot.clone();
        self.needs_clear = update.snapshot.has_pending || self.copy.is_some();
    }

    pub(crate) fn complete(
        &mut self,
        id: u64,
        result: Result<ClipboardUpdate, String>,
    ) -> Option<(ClipboardAction, Result<ClipboardOutcome, String>)> {
        let operation = if self.copy.as_ref().is_some_and(|op| op.id == id) {
            self.copy.take()?
        } else if self.clear.as_ref().is_some_and(|op| op.operation.id == id) {
            self.clear.take()?.operation
        } else {
            return None;
        };
        if operation.generation != self.generation {
            return None;
        }
        let result = result.and_then(|update| {
            self.apply_update(&update);
            update.result
        });
        Some((operation.action, result))
    }

    pub(crate) fn poll(&mut self) -> Option<Result<ClipboardOutcome, String>> {
        let update = self.service.latest_update();
        if update.sequence <= self.sequence {
            return None;
        }
        self.apply_update(&update);
        (update.event == ClipboardEvent::Expiry).then_some(update.result)
    }
}

pub(crate) async fn wait_for_clipboard(
    mut completion: ClipboardBarrier,
) -> Result<ClipboardUpdate, String> {
    let _ = completion.wait_for(Option::is_some).await;
    completion
        .borrow()
        .clone()
        .unwrap_or_else(|| Err("Clipboard task ended without a result".into()))
}
