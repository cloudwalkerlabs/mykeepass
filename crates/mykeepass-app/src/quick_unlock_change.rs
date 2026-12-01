//! One enrollment command with session cancellation and write ordering.

use mykeepass_platform_desktop::QuickUnlockOperation;
use tokio::sync::watch;

pub(crate) type ChangeCompletion = Option<Result<(), String>>;
pub(crate) type ChangeBarrier = watch::Receiver<ChangeCompletion>;

struct ActiveChange {
    id: u64,
    generation: u64,
    operation: QuickUnlockOperation,
    completion: ChangeBarrier,
}

#[derive(Default)]
pub(crate) struct QuickUnlockChanges {
    generation: u64,
    next_id: u64,
    active: Option<ActiveChange>,
}

impl QuickUnlockChanges {
    pub(crate) fn pending(&self) -> bool {
        self.active.is_some()
    }

    pub(crate) fn begin(
        &mut self,
    ) -> Option<(u64, QuickUnlockOperation, watch::Sender<ChangeCompletion>)> {
        if self.pending() {
            return None;
        }
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        let operation = QuickUnlockOperation::default();
        let (sender, completion) = watch::channel(None);
        self.active = Some(ActiveChange {
            id,
            generation: self.generation,
            operation: operation.clone(),
            completion,
        });
        Some((id, operation, sender))
    }

    pub(crate) fn invalidate(&mut self) -> Option<ChangeBarrier> {
        self.generation = self.generation.wrapping_add(1);
        // Retain the slot until completion, even when a native prompt cannot
        // be interrupted. Locking never queues a second enrollment worker.
        self.active
            .as_ref()
            .and_then(|active| active.operation.cancel().then(|| active.completion.clone()))
    }

    pub(crate) fn complete(&mut self, id: u64) -> bool {
        if self.active.as_ref().map(|active| active.id) != Some(id) {
            return false;
        }
        let Some(active) = self.active.take() else {
            return false;
        };
        active.generation == self.generation
    }
}

pub(crate) async fn wait_for_change(mut completion: ChangeBarrier) -> Result<(), String> {
    let _ = completion.wait_for(Option::is_some).await;
    completion
        .borrow()
        .clone()
        .unwrap_or_else(|| Err("Quick-Unlock task ended without a result".into()))
}
