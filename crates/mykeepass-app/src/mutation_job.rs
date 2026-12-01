//! One captured vault mutation, with cancellation before admission and lock ordering.
use crate::state::{EntryDraft, Message, apply_draft_to_entry, find_entry_group_uuid};
use iced::Task;
use mykeepass_core::{VaultService, VaultWorker};
use mykeepass_kdbx::FormatVersion;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use tokio::sync::{Mutex, watch};
use uuid::Uuid;

type Barrier = watch::Receiver<Option<Result<(), String>>>;

pub(crate) enum Mutation {
    CreateGroup(Uuid, String),
    RenameGroup(Uuid, String),
    DeleteGroup(Uuid, Uuid),
    SaveEntry(Box<EntryDraft>),
    DeleteEntry(Uuid, bool),
    RemoveAttachment(Uuid, String),
    RestoreHistory(Uuid, usize),
}

/// Captured mutation result; secrets remain in the vault or editor draft.
#[derive(Debug, Clone)]
pub struct MutationReceipt {
    pub(crate) effect: MutationEffect,
    pub(crate) saved: Result<bool, String>,
}
#[derive(Debug, Clone)]
pub(crate) enum MutationEffect {
    GroupCreated(Uuid),
    GroupRenamed,
    GroupDeleted(Uuid),
    EntrySaved(Uuid),
    EntryDeleted(bool),
    AttachmentRemoved(String),
    HistoryRestored,
}
impl MutationEffect {
    pub(crate) fn notice(&self) -> String {
        match self {
            Self::GroupCreated(_) => "Group created".into(),
            Self::GroupRenamed => "Group renamed".into(),
            Self::GroupDeleted(_) => "Group deleted".into(),
            Self::EntrySaved(_) => "Entry saved".into(),
            Self::EntryDeleted(true) => "Entry permanently deleted".into(),
            Self::EntryDeleted(false) => "Entry moved to Recycle Bin".into(),
            Self::AttachmentRemoved(name) => format!("Removed attachment '{name}'"),
            Self::HistoryRestored => "Restored entry from history snapshot".into(),
        }
    }
}
impl Mutation {
    fn apply(self, vault: &mut VaultService) -> Result<MutationEffect, mykeepass_core::VaultError> {
        Ok(match self {
            Self::CreateGroup(parent, name) => {
                MutationEffect::GroupCreated(vault.create_group(parent, &name)?)
            }
            Self::RenameGroup(uuid, name) => {
                vault.rename_group(uuid, &name)?;
                MutationEffect::GroupRenamed
            }
            Self::DeleteGroup(uuid, root) => {
                vault.delete_group(uuid, false)?;
                MutationEffect::GroupDeleted(root)
            }
            Self::SaveEntry(draft) => {
                let uuid = if let Some(uuid) = draft.editing_uuid {
                    let current = find_entry_group_uuid(&vault.database()?.root, uuid);
                    // Validate the destination before updating so an invalid move cannot
                    // leave a partially applied editor command.
                    if vault.database()?.find_group(draft.group_uuid).is_none() {
                        return Err(mykeepass_core::VaultError::GroupNotFound(draft.group_uuid));
                    }
                    vault.update_entry(uuid, |entry| apply_draft_to_entry(entry, &draft))?;
                    if current != Some(draft.group_uuid) {
                        vault.move_entry(uuid, draft.group_uuid)?;
                    }
                    uuid
                } else {
                    let mut entry = mykeepass_kdbx::Entry::new();
                    apply_draft_to_entry(&mut entry, &draft);
                    vault.add_entry(draft.group_uuid, entry)?
                };
                MutationEffect::EntrySaved(uuid)
            }
            Self::DeleteEntry(uuid, permanent) => {
                vault.delete_entry(uuid, permanent)?;
                MutationEffect::EntryDeleted(permanent)
            }
            Self::RemoveAttachment(uuid, name) => {
                vault.remove_attachment(uuid, &name)?;
                MutationEffect::AttachmentRemoved(name)
            }
            Self::RestoreHistory(uuid, index) => {
                vault.restore_entry_history(uuid, index)?;
                MutationEffect::HistoryRestored
            }
        })
    }
}
struct Active {
    id: u64,
    generation: u64,
    form: u64,
    editor: u64,
    phase: Arc<AtomicU8>, // pending=0, admitted=1, cancelled=2
    finished: Barrier,
}
#[derive(Default)]
pub(crate) struct MutationJobs {
    generation: u64,
    next_id: u64,
    active: Option<Active>,
}
impl MutationJobs {
    pub(crate) fn pending(&self) -> bool {
        self.active.is_some()
    }
    pub(crate) fn start(
        &mut self,
        vault: Arc<Mutex<VaultService>>,
        mutation: Mutation,
        form: u64,
        editor: u64,
    ) -> Option<Task<Message>> {
        if self.pending() {
            return None;
        }
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        let phase = Arc::new(AtomicU8::new(0));
        let (finished, barrier) = watch::channel(None);
        self.active = Some(Active {
            id,
            generation: self.generation,
            form,
            editor,
            phase: phase.clone(),
            finished: barrier,
        });
        Some(Task::perform(
            async move {
                VaultWorker::new(vault)
                    .run(move |vault| {
                        let result = if phase
                            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            mutation
                                .apply(vault)
                                .map(|effect| {
                                    let saved = if vault.path().is_some()
                                        && vault.format_version().ok() != Some(FormatVersion::V3_1)
                                    {
                                        vault.save().map(|()| true).map_err(|e| e.to_string())
                                    } else {
                                        Ok(false)
                                    };
                                    MutationReceipt { effect, saved }
                                })
                                .map(Some)
                                .map_err(|e| e.to_string())
                        } else {
                            Ok(None)
                        };
                        let status =
                            result
                                .as_ref()
                                .map(|_| ())
                                .map_err(Clone::clone)
                                .and_then(|()| {
                                    result
                                        .as_ref()
                                        .ok()
                                        .and_then(Option::as_ref)
                                        .map_or(Ok(()), |receipt| receipt.saved.clone().map(|_| ()))
                                });
                        let _ = finished.send(Some(status));
                        Ok(result)
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(std::convert::identity)
            },
            move |result| Message::MutationCompleted(id, result),
        ))
    }
    pub(crate) fn invalidate(&mut self) -> Option<Barrier> {
        self.generation = self.generation.wrapping_add(1);
        self.active.as_ref().and_then(|active| {
            (active
                .phase
                .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                == Err(1))
            .then(|| active.finished.clone())
        })
    }
    pub(crate) fn complete(&mut self, id: u64) -> Option<(u64, u64)> {
        if self.active.as_ref().map(|active| active.id) != Some(id) {
            return None;
        }
        let active = self.active.take()?;
        (active.generation == self.generation).then_some((active.form, active.editor))
    }
}
