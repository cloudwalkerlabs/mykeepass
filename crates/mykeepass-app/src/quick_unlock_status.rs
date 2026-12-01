//! One in-flight platform status query, coalesced to the latest vault path.

use iced::Task;
use mykeepass_platform_desktop::{QuickUnlockManager, QuickUnlockStatus};

use crate::Message;

#[derive(Default)]
pub(crate) struct QuickUnlockStatusCache {
    key: Option<String>,
    generation: u64,
    operation: Option<u64>,
    result: Option<Result<QuickUnlockStatus, String>>,
}

impl QuickUnlockStatusCache {
    pub(crate) fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.result = None;
        // Retain the in-flight operation until it finishes. Even a slow native
        // call cannot create a growing queue of blocking workers while typing.
    }

    pub(crate) fn refresh(
        &mut self,
        key: Option<String>,
        manager: QuickUnlockManager,
    ) -> Option<Task<Message>> {
        if self.key != key {
            self.key = key;
            self.invalidate();
        }
        let key = self.key.as_ref()?;
        if self.operation.is_some() || self.result.is_some() {
            return None;
        }
        let id = self.generation;
        let key = key.clone();
        self.operation = Some(id);
        Some(Task::perform(
            async move { manager.query_status(key).await.map_err(|e| e.to_string()) },
            move |result| Message::QuickUnlockStatusCompleted(id, result),
        ))
    }

    pub(crate) fn complete(&mut self, id: u64, result: Result<QuickUnlockStatus, String>) {
        if self.operation != Some(id) {
            return;
        }
        self.operation = None;
        if self.generation == id {
            self.result = Some(result);
        }
    }

    pub(crate) fn result_for(&self, key: &str) -> Option<Result<QuickUnlockStatus, &str>> {
        if self.key.as_deref() != Some(key) {
            return None;
        }
        self.result
            .as_ref()
            .map(|result| result.as_ref().copied().map_err(String::as_str))
    }
}
