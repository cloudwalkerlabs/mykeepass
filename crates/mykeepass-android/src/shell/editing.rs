use super::{
    DOCUMENT_PICKER_GRACE, MobileUi, State, count_usize, is_workspace, model,
    show_pending_publication,
};
use mykeepass_app_model::{
    AppCommand, AppEvent, CustomFieldInput, EntryDraftInput, GroupNodeView, PickedBytes,
};
use mykeepass_core::{PassphraseConfig, PasswordConfig};
use mykeepass_slint_mobile_view::{CustomFieldRow, EditGroupRow, MobileAppWindow};
use secrecy::{ExposeSecret, SecretString};
use slint::{Model, ModelRc, ModelTracker, SharedString, VecModel};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

#[derive(Default)]
pub(super) struct Editing {
    pub(super) groups: Arc<Vec<GroupNodeView>>,
    pub(super) group_index: Arc<HashMap<Uuid, usize>>,
    mutation: u64,
    destination_group: Option<Uuid>,
    active_group: Option<Uuid>,
    new_group: bool,
    dirty: bool,
    return_to: &'static str,
    after_save: &'static str,
    move_entry: bool,
    confirm: Option<Confirmation>,
    generator_op: u64,
    generated: Option<SecretString>,
    output_op: u64,
    picker_generation: u64,
}

enum Confirmation {
    Discard,
    Lock,
    Run(Box<AppCommand>, &'static str),
}

impl Confirmation {
    fn run(command: AppCommand, after: &'static str) -> Self {
        Self::Run(Box::new(command), after)
    }
}

enum FileAction {
    Keyfile,
    Import(Uuid),
    Export(Uuid, String),
}

enum Selection {
    Bytes(PickedBytes),
    Destination(String),
}

impl MobileUi {
    pub(super) fn bind_editing(&self, window: &MobileAppWindow) {
        let ui = self.clone();
        window.on_edit_action(move |action| {
            ui.update(|ui, win, state| ui.edit_action(win, state, &action));
        });
        let ui = self.clone();
        window.on_select_edit_group(move |id| {
            ui.update(|_, win, state| select_group(win, state, &id));
        });
        let ui = self.clone();
        window.on_move_to_group(move |id| {
            ui.update(|ui, win, state| ui.move_to(win, state, &id));
        });
        let ui = self.clone();
        window.on_choose_attachment(move |action, name| {
            ui.update(|ui, win, state| ui.attachment(win, state, &action, name.to_string()));
        });
        let ui = self.clone();
        window.on_restore_history(move |index| {
            ui.update(|_, win, state| {
                if let Some(entry) = &state.detail
                    && let Ok(history_index) = usize::try_from(index)
                {
                    confirm(win, state, "history", "Restore this version? The current entry will be saved in history according to the vault’s history limits.", "Restore", Confirmation::run(AppCommand::RestoreEntryHistory {
                        entry_uuid: entry.uuid, history_index,
                    }, "history"));
                }
            });
        });
        let ui = self.clone();
        window.on_draft_edited(move || ui.update(|_, _, state| state.editing.dirty = true));
        let ui = self.clone();
        window.on_change_custom_field(move |index, key, value, is_protected| {
            ui.update(|_, win, state| {
                with_fields(win, |fields| {
                    fields.set_row_data(
                        count_usize(index),
                        CustomFieldRow {
                            key,
                            value,
                            is_protected,
                        },
                    );
                    state.editing.dirty = true;
                });
            });
        });
        let ui = self.clone();
        window.on_remove_custom_field(move |index| {
            ui.update(|_, win, state| {
                with_fields(win, |fields| {
                    let index = count_usize(index);
                    if index < fields.row_count() {
                        fields.remove(index);
                        state.editing.dirty = true;
                    }
                });
            });
        });
        let ui = self.clone();
        window.on_generate_secret(move |passphrase| {
            ui.update(|ui, win, state| ui.generate(win, state, passphrase));
        });
    }

    #[allow(clippy::too_many_lines)]
    fn edit_action(&self, win: &MobileAppWindow, state: &mut State, action: &str) {
        if win.get_editing_busy() || win.get_picker_busy() {
            return;
        }
        match action {
            "new-entry" => start_entry(win, state, false),
            "edit-entry" => start_entry(win, state, true),
            "save-entry" => self.save_entry(win, state),
            "add-field" => {
                with_fields(win, |fields| {
                    fields.push(CustomFieldRow::default());
                    state.editing.dirty = true;
                });
            }
            "delete-entry" => {
                if let Some(entry) = &state.detail {
                    let permanent = win.get_entry_in_bin();
                    confirm(
                        win,
                        state,
                        "detail",
                        delete_prompt(permanent, "this entry"),
                        "Delete",
                        Confirmation::run(
                            AppCommand::DeleteEntry {
                                entry_uuid: entry.uuid,
                                permanent,
                            },
                            "entries",
                        ),
                    );
                }
            }
            "move-entry" | "move-group" => {
                state.editing.move_entry = action == "move-entry";
                state.editing.return_to = if state.editing.move_entry {
                    "detail"
                } else {
                    "group-actions"
                };
                show(win, "move");
            }
            "recycled-groups" => {
                win.set_move_from_bin(!win.get_move_from_bin());
            }
            "new-group" | "rename-group" => {
                state.editing.new_group = action == "new-group";
                state.editing.dirty = false;
                if state.editing.new_group {
                    win.set_editor_heading("New subgroup".into());
                    win.set_edit_group_name(SharedString::default());
                } else {
                    win.set_editor_heading("Rename group".into());
                    win.set_edit_group_name(win.get_group_heading());
                }
                show(win, "group-editor");
            }
            "save-group" => {
                if let Some(group_uuid) = state.editing.active_group {
                    let name = win.get_edit_group_name().to_string();
                    let command = if state.editing.new_group {
                        AppCommand::CreateGroup {
                            parent_uuid: group_uuid,
                            name,
                        }
                    } else {
                        AppCommand::RenameGroup { group_uuid, name }
                    };
                    self.mutate(win, state, command, "groups");
                }
            }
            "delete-group" => {
                if let Some(group_uuid) = state.editing.active_group {
                    let permanent = win.get_group_in_bin();
                    confirm(
                        win,
                        state,
                        "group-actions",
                        delete_prompt(permanent, "this group and its contents"),
                        "Delete",
                        Confirmation::run(
                            AppCommand::DeleteGroup {
                                group_uuid,
                                permanent,
                            },
                            "groups",
                        ),
                    );
                }
            }
            "empty-bin" => confirm(
                win,
                state,
                "entries",
                "Permanently delete every entry and group in the Recycle Bin?",
                "Empty bin",
                Confirmation::run(AppCommand::EmptyRecycleBin, "entries"),
            ),
            "upgrade" => confirm(
                win,
                state,
                "entries",
                "Upgrade the private vault copy to KDBX 4.1? Publish it when you’re ready to update the storage copy.",
                "Upgrade",
                Confirmation::run(AppCommand::UpgradeVaultToV4_1, "entries"),
            ),
            "confirm" => match state.editing.confirm.take() {
                Some(Confirmation::Discard) => discard(win, state),
                Some(Confirmation::Lock) => self.lock(win, state),
                Some(Confirmation::Run(command, after)) => {
                    show(win, state.editing.return_to);
                    self.mutate(win, state, *command, after);
                }
                None => {}
            },
            "retry-save" => {
                let after = state.editing.after_save;
                self.mutate(win, state, AppCommand::SaveVault, after);
            }
            "generate-keyfile" => self.pick_file(win, state, FileAction::Keyfile),
            "files" => show(win, "files"),
            "history" => show(win, "history"),
            "generator" => {
                win.set_generator_for_editor(win.get_screen() == "entry-editor");
                win.set_generator_passphrase(false);
                show(win, "generator");
                self.generate(win, state, false);
            }
            "copy-generated" => {
                if let Some(secret) = &state.editing.generated {
                    self.controller.submit(AppCommand::CopyToClipboard {
                        label: "Generated secret".into(),
                        secret: secret.clone(),
                        ttl_secs: state.clipboard_ttl,
                    });
                }
            }
            "apply-generated" => {
                if win.get_generator_for_editor()
                    && let Some(secret) = &state.editing.generated
                {
                    win.set_editor_password(secret.expose_secret().into());
                    state.editing.dirty = true;
                    leave_generator(win, state);
                }
            }
            _ => {}
        }
    }

    fn generate(&self, win: &MobileAppWindow, state: &mut State, passphrase: bool) {
        if win.get_screen() != "generator" {
            return;
        }
        clear_generator(win, state);
        win.set_status_text(SharedString::default());
        let command = if passphrase {
            AppCommand::GeneratePassphrase(PassphraseConfig::default())
        } else {
            AppCommand::GeneratePassword(PasswordConfig::default())
        };
        state.editing.generator_op = self.controller.submit(command);
    }

    fn save_entry(&self, win: &MobileAppWindow, state: &mut State) {
        let Some(group_uuid) = state.editing.destination_group else {
            return;
        };
        let custom_fields = win
            .get_editor_fields()
            .iter()
            .map(|field| CustomFieldInput {
                key: field.key.to_string(),
                value: SecretString::from(field.value.to_string()),
                protected: field.is_protected,
            })
            .collect();
        let draft = EntryDraftInput {
            editing_uuid: state.detail.as_ref().map(|entry| entry.uuid),
            group_uuid,
            title: win.get_editor_title().to_string(),
            username: win.get_editor_user().to_string(),
            password: SecretString::from(win.get_editor_password().to_string()),
            url: win.get_editor_url().to_string(),
            tags: win.get_editor_tags().to_string(),
            notes: win.get_editor_notes().to_string(),
            custom_fields,
        };
        let command = if draft.editing_uuid.is_some() {
            AppCommand::SaveEntryAtRevision {
                draft,
                revision: state.detail_revision,
            }
        } else {
            AppCommand::SaveEntry(draft)
        };
        self.mutate(win, state, command, "detail");
    }

    fn move_to(&self, win: &MobileAppWindow, state: &mut State, id: &str) {
        let Ok(target) = Uuid::parse_str(id) else {
            return;
        };
        if group(state, target).is_none_or(|row| row.in_recycle_bin) {
            return;
        }
        if state.editing.move_entry {
            if let Some(entry) = &state.detail {
                if entry.group_uuid == target {
                    show(win, "detail");
                    return;
                }
                self.mutate(
                    win,
                    state,
                    AppCommand::MoveEntry {
                        entry_uuid: entry.uuid,
                        target_group_uuid: target,
                    },
                    "detail",
                );
            }
        } else if let Some(group_uuid) = state.editing.active_group {
            self.mutate(
                win,
                state,
                AppCommand::MoveGroup {
                    group_uuid,
                    target_parent_uuid: target,
                },
                "groups",
            );
        }
    }

    fn mutate(
        &self,
        win: &MobileAppWindow,
        state: &mut State,
        command: AppCommand,
        after: &'static str,
    ) {
        if win.get_editing_busy()
            || (win.get_save_retry() && !matches!(command, AppCommand::SaveVault))
        {
            return;
        }
        state.editing.after_save = after;
        state.query_op = 0;
        state.search_generation += 1;
        win.set_editing_busy(true);
        win.set_status_text("Saving vault…".into());
        state.editing.mutation = self.controller.submit(command);
    }

    fn attachment(&self, win: &MobileAppWindow, state: &mut State, action: &str, name: String) {
        let Some(entry) = &state.detail else {
            return;
        };
        let entry_uuid = entry.uuid;
        match action {
            "remove" => confirm(
                win,
                state,
                "files",
                "Remove this attachment from the current entry?",
                "Remove",
                Confirmation::run(AppCommand::RemoveAttachment { entry_uuid, name }, "files"),
            ),
            "import" => self.pick_file(win, state, FileAction::Import(entry_uuid)),
            "export" => self.pick_file(win, state, FileAction::Export(entry_uuid, name)),
            _ => {}
        }
    }

    fn pick_file(&self, win: &MobileAppWindow, state: &mut State, action: FileAction) {
        if win.get_editing_busy() || win.get_busy() || win.get_picker_busy() {
            return;
        }
        let Some(picker) = self.controller.file_picker() else {
            win.set_status_text("File picker unavailable".into());
            return;
        };
        let Some(runtime) = self.controller.runtime_handle() else {
            return;
        };
        let ui = self.clone();
        super::clear_inputs(win);
        win.set_picker_busy(true);
        win.set_status_text("Waiting for file picker…".into());
        state.editing.picker_generation += 1;
        let generation = state.editing.picker_generation;
        let form = state.form_generation;
        let epoch = self.controller.session_epoch();
        let started = Instant::now();
        runtime.spawn_blocking(move || {
            let result = match &action {
                FileAction::Keyfile => picker
                    .pick_output("Vault.keyx")
                    .map(|item| item.map(Selection::Destination)),
                FileAction::Import(_) => picker
                    .pick_import_attachment()
                    .map(|item| item.map(Selection::Bytes)),
                FileAction::Export(_, name) => picker
                    .pick_output(name)
                    .map(|item| item.map(Selection::Destination)),
            };
            let _ = slint::invoke_from_event_loop(move || {
                ui.update(|ui, win, state| {
                    if state.editing.picker_generation == generation
                        && state.form_generation == form
                        && ui.controller.session_epoch() == epoch
                    {
                        if !matches!(action, FileAction::Keyfile)
                            && started.elapsed() >= DOCUMENT_PICKER_GRACE
                        {
                            ui.lock(win, state);
                            return;
                        }
                        win.set_picker_busy(false);
                        ui.file_picked(win, state, action, result);
                    }
                });
            });
        });
    }

    fn file_picked(
        &self,
        win: &MobileAppWindow,
        state: &mut State,
        action: FileAction,
        result: Result<Option<Selection>, String>,
    ) {
        win.set_status_text(SharedString::default());
        let command = match (action, result) {
            (FileAction::Import(entry_uuid), Ok(Some(Selection::Bytes(file)))) => {
                self.mutate(
                    win,
                    state,
                    AppCommand::ImportScopedAttachment { entry_uuid, file },
                    "files",
                );
                return;
            }
            (
                FileAction::Export(entry_uuid, name),
                Ok(Some(Selection::Destination(destination))),
            ) => AppCommand::ExportScopedAttachment {
                entry_uuid,
                name,
                destination,
            },
            (FileAction::Keyfile, Ok(Some(Selection::Destination(destination)))) => {
                AppCommand::GenerateScopedKeyFile { destination }
            }
            (_, Err(error)) => {
                win.set_status_text(error.into());
                return;
            }
            _ => return,
        };
        win.set_editing_busy(true);
        win.set_status_text("Writing document…".into());
        state.editing.output_op = self.controller.submit(command);
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn apply_edit_event(
        &self,
        win: &MobileAppWindow,
        state: &mut State,
        event: AppEvent,
    ) {
        let current = self.controller.session_epoch();
        match event {
            AppEvent::SecretGenerated {
                epoch,
                op_id,
                result,
            } if epoch == current
                && op_id == state.editing.generator_op
                && win.get_screen() == "generator" =>
            {
                match result {
                    Ok(generated) => {
                        win.set_generator_output(generated.secret.expose_secret().into());
                        win.set_generator_entropy(
                            format!("~{:.0} bits of entropy", generated.entropy_bits).into(),
                        );
                        state.editing.generated = Some(generated.secret);
                    }
                    Err(error) => win.set_status_text(error.into()),
                }
            }
            AppEvent::ScopedOutputWritten {
                epoch,
                op_id,
                result,
            } if epoch == current && op_id == state.editing.output_op => {
                win.set_editing_busy(false);
                win.set_status_text(match result {
                    Ok(()) if is_workspace(win) => "Attachment exported".into(),
                    Ok(()) => {
                        "Keyfile generated. Add the saved file to use it with this vault.".into()
                    }
                    Err(error) => error.into(),
                });
            }
            AppEvent::MutationApplied {
                epoch,
                op_id,
                notice,
                mut page,
            } if epoch == current && op_id == state.editing.mutation => {
                win.set_editing_busy(false);
                win.set_save_retry(false);
                let after = state.editing.after_save;
                let selected = page.selected_entry.take();
                let revision = page.revision;
                super::apply_workspace(win, state, page, false);
                if let Some(id) = state.group {
                    if let Some(row) = group(state, id).filter(|row| !row.in_recycle_bin) {
                        win.set_group_label(row.name.as_str().into());
                    } else {
                        state.group = None;
                        win.set_group_label("All groups".into());
                    }
                }
                clear_draft(win, state);
                if let Some(entry) =
                    selected.filter(|_| matches!(after, "detail" | "files" | "history"))
                {
                    super::show_detail(win, state, entry, revision);
                    show(win, after);
                } else {
                    super::clear_detail(win, state);
                    show(win, if after == "groups" { after } else { "entries" });
                }
                self.query(win, state, count_usize(win.get_entry_page()), None);
                show_pending_publication(win);
                win.set_status_text(notice.into());
            }
            AppEvent::MutationFailed {
                epoch,
                op_id,
                error,
                changed,
            } if epoch == current && op_id == state.editing.mutation => {
                win.set_editing_busy(false);
                if changed {
                    clear_draft(win, state);
                    super::clear_detail(win, state);
                    state.editing.after_save = "entries";
                    win.set_save_retry(true);
                    show(win, "entries");
                }
                win.set_status_text(error.into());
            }
            _ => {}
        }
    }
}

fn show(win: &MobileAppWindow, screen: &str) {
    if screen != "detail" {
        win.set_entry_password(SharedString::default());
        win.set_password_revealed(false);
    }
    win.set_status_text(SharedString::default());
    win.set_screen(screen.into());
}

fn with_fields(win: &MobileAppWindow, apply: impl FnOnce(&VecModel<CustomFieldRow>)) {
    if let Some(fields) = win
        .get_editor_fields()
        .as_any()
        .downcast_ref::<VecModel<CustomFieldRow>>()
    {
        apply(fields);
    }
}

fn delete_prompt(permanent: bool, item: &str) -> String {
    if permanent {
        format!("Permanently delete {item}?")
    } else {
        format!("Delete {item}? The Recycle Bin keeps deleted items when enabled.")
    }
}

fn confirm(
    win: &MobileAppWindow,
    state: &mut State,
    return_to: &'static str,
    text: impl Into<SharedString>,
    label: &str,
    action: Confirmation,
) {
    state.editing.return_to = return_to;
    state.editing.confirm = Some(action);
    win.set_confirm_text(text.into());
    win.set_confirm_label(label.into());
    show(win, "confirm");
}

fn select_group(win: &MobileAppWindow, state: &mut State, id: &str) {
    if let Ok(uuid) = Uuid::parse_str(id)
        && let Some(group) = group(state, uuid).filter(|row| !row.is_recycle_bin)
    {
        win.set_group_heading(group.name.as_str().into());
        win.set_group_is_root(group.is_root);
        win.set_group_in_bin(group.in_recycle_bin);
        state.editing.active_group = Some(uuid);
        show(win, "group-actions");
    }
}

fn start_entry(win: &MobileAppWindow, state: &mut State, existing: bool) {
    clear_draft(win, state);
    if !existing {
        super::clear_detail(win, state);
    }
    let entry = state.detail.as_ref();
    let selected_group = entry.map(|entry| entry.group_uuid).or(state.group);
    let destination =
        selected_group.map_or_else(|| state.editing.groups.first(), |uuid| group(state, uuid));
    let Some(destination) = destination.filter(|row| !row.in_recycle_bin) else {
        return;
    };
    win.set_entry_group_name(destination.name.as_str().into());
    state.editing.destination_group = Some(destination.uuid);
    win.set_editor_heading(if existing {
        "Edit entry".into()
    } else {
        "New entry".into()
    });
    if let Some(entry) = entry {
        win.set_editor_title(entry.title.as_str().into());
        win.set_editor_user(entry.username.as_str().into());
        win.set_editor_password(entry.password.expose_secret().into());
        win.set_editor_url(entry.url.as_str().into());
        win.set_editor_tags(entry.tags.as_str().into());
        win.set_editor_notes(entry.notes.as_str().into());
        win.set_editor_fields(model(entry.custom_fields.iter().map(|field| {
            CustomFieldRow {
                key: field.key.as_str().into(),
                value: field.value.expose_secret().into(),
                is_protected: field.protected,
            }
        })));
    } else {
        win.set_editor_fields(ModelRc::new(VecModel::default()));
    }
    show(win, "entry-editor");
}

fn clear_draft(win: &MobileAppWindow, state: &mut State) {
    win.set_editor_title(SharedString::default());
    win.set_editor_user(SharedString::default());
    win.set_editor_password(SharedString::default());
    win.set_editor_reveal(false);
    win.set_editor_url(SharedString::default());
    win.set_editor_tags(SharedString::default());
    win.set_editor_notes(SharedString::default());
    win.set_editor_fields(ModelRc::default());
    win.set_edit_group_name(SharedString::default());
    state.editing.destination_group = None;
    state.editing.dirty = false;
}

fn clear_generator(win: &MobileAppWindow, state: &mut State) {
    state.editing.generator_op = 0;
    state.editing.generated = None;
    win.set_generator_output(SharedString::default());
    win.set_generator_entropy(SharedString::default());
}

fn leave_generator(win: &MobileAppWindow, state: &mut State) {
    clear_generator(win, state);
    show(
        win,
        if win.get_generator_for_editor() {
            "entry-editor"
        } else {
            "entries"
        },
    );
}

fn discard(win: &MobileAppWindow, state: &mut State) {
    let screen = if win.get_screen() == "confirm" {
        state.editing.return_to.into()
    } else {
        win.get_screen()
    };
    clear_draft(win, state);
    show(
        win,
        if screen == "group-editor" {
            "group-actions"
        } else if state.detail.is_some() {
            "detail"
        } else {
            "entries"
        },
    );
}

pub(super) fn confirm_lock(win: &MobileAppWindow, state: &mut State) -> bool {
    if !state.editing.dirty || win.get_editing_busy() || win.get_screen() == "confirm" {
        return false;
    }
    let screen = match win.get_screen().as_str() {
        "entry-editor" => "entry-editor",
        "group-editor" => "group-editor",
        "generator" => "generator",
        _ => return false,
    };
    confirm(
        win,
        state,
        screen,
        "Discard this draft and lock the vault?",
        "Discard and lock",
        Confirmation::Lock,
    );
    true
}

pub(super) fn back(win: &MobileAppWindow, state: &mut State) -> bool {
    if win.get_editing_busy() || (win.get_picker_busy() && win.get_screen() == "files") {
        return true;
    }
    match win.get_screen().as_str() {
        "entry-editor" | "group-editor" if state.editing.dirty => {
            let source = if win.get_screen() == "entry-editor" {
                "entry-editor"
            } else {
                "group-editor"
            };
            confirm(
                win,
                state,
                source,
                "Discard the changes to this draft?",
                "Discard",
                Confirmation::Discard,
            );
        }
        "entry-editor" | "group-editor" => discard(win, state),
        "confirm" => {
            state.editing.confirm = None;
            show(win, state.editing.return_to);
        }
        "move" => show(win, state.editing.return_to),
        "generator" => leave_generator(win, state),
        "group-actions" => show(win, "groups"),
        "files" | "history" => show(win, "detail"),
        _ => return false,
    }
    true
}

pub(super) fn reset(win: &MobileAppWindow, state: &mut State) {
    clear_draft(win, state);
    clear_generator(win, state);
    state.editing = Editing::default();
    win.set_edit_groups(ModelRc::default());
    win.set_editing_busy(false);
    win.set_save_retry(false);
    win.set_move_from_bin(false);
}

pub(super) fn group(state: &State, uuid: Uuid) -> Option<&GroupNodeView> {
    state
        .editing
        .groups
        .get(*state.editing.group_index.get(&uuid)?)
}

pub(super) struct EditGroups(pub(super) Arc<Vec<GroupNodeView>>);

impl Model for EditGroups {
    type Data = EditGroupRow;

    fn row_count(&self) -> usize {
        self.0.len()
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        self.0.get(row).map(|group| EditGroupRow {
            id: group.uuid.to_string().into(),
            name: group.name.as_str().into(),
            depth: super::count(group.depth),
            count: super::count(group.total_entries),
            in_bin: group.in_recycle_bin,
            bin: group.is_recycle_bin,
            is_root: group.is_root,
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &()
    }
}
