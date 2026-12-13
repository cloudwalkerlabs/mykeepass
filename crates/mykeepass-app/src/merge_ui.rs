use super::{AppCommand, AppController, AppWindow, DialogWindows, track_idle_activity};
use mykeepass_core::vault::MergePreview;
use mykeepass_slint_view::{MergeDialog, MergeRow};
use slint::{ComponentHandle, Model, VecModel};
use std::{rc::Rc, sync::Arc};
use uuid::Uuid;

fn selected(ui: &AppWindow) -> Option<(Uuid, Uuid)> {
    Some((
        Uuid::parse_str(&ui.get_merge_target()).ok()?,
        Uuid::parse_str(&ui.get_detail_entry_uuid()).ok()?,
    ))
}

pub(super) fn wire(ui: &AppWindow, controller: &Arc<AppController>, dialogs: &Rc<DialogWindows>) {
    let merge_windows = Rc::downgrade(dialogs);
    ui.on_merge_theme_changed(move |dark| {
        if let Some(windows) = merge_windows.upgrade()
            && let Some(dialog) = windows.merge.borrow().as_ref()
        {
            dialog.set_dark(dark);
        }
    });
    let weak = ui.as_weak();
    let controller = Arc::clone(controller);
    let dialogs = Rc::clone(dialogs);
    ui.on_review_merge(move || {
        let Some(ui) = weak.upgrade() else { return };
        if let Some((keep, remove)) = selected(&ui) {
            ui.set_error("".into());
            dialogs.merge_request.set(Some(
                controller.submit(AppCommand::PreviewMerge { keep, remove }),
            ));
        }
    });
}

pub(super) fn show(
    ui: &AppWindow,
    controller: &Arc<AppController>,
    dialogs: &DialogWindows,
    preview: MergePreview,
    epoch: u64,
) -> Result<(), String> {
    let pair = preview.pair;
    let Some(ids) = selected(ui) else {
        return Ok(());
    };
    if ids != (pair.keep, pair.remove) {
        return Ok(());
    }
    let dialog = MergeDialog::new().map_err(|e| e.to_string())?;
    track_idle_activity(dialog.window());
    dialog.set_dark(ui.get_dark());
    populate(&dialog, preview);
    let weak = dialog.as_weak();
    dialog.on_cancel(move || {
        if let Some(d) = weak.upgrade() {
            let _ = d.hide();
        }
    });
    let weak = dialog.as_weak();
    let main = ui.as_weak();
    let controller = Arc::clone(controller);
    dialog.on_confirm(move || {
        let (Some(d), Some(ui)) = (weak.upgrade(), main.upgrade()) else {
            return;
        };
        if d.get_remaining() != 0 || controller.session_epoch() != epoch || ui.get_mutating() {
            return;
        }
        let _ = d.hide();
        if selected(&ui) != Some(ids) || ui.get_editing_entry() {
            ui.set_error("Selection changed. Review the merge again.".into());
            return;
        }
        let use_second = d.get_conflicts().iter().map(|r| r.choice == 2).collect();
        ui.set_merge_target("".into());
        ui.set_merge_title("".into());
        ui.set_mutating(true);
        ui.set_mutating_label("Merging entries…".into());
        controller.submit(AppCommand::MergeEntries { pair, use_second });
    });
    if let Some(previous) = dialogs.merge.take() {
        let _ = previous.hide();
    }
    dialog.show().map_err(|e| e.to_string())?;
    dialogs.merge.replace(Some(dialog));
    Ok(())
}

/// Populate the review window and track explicit choices for every conflict.
pub fn populate(dialog: &MergeDialog, preview: MergePreview) {
    dialog.set_destination(preview.first.into());
    dialog.set_source(preview.second.into());
    dialog.set_recycle(preview.recycle);
    let rows = preview
        .conflicts
        .into_iter()
        .map(|c| MergeRow {
            field: c.field.into(),
            first: c.first.into(),
            second: c.second.into(),
            choice: 0,
        })
        .collect::<Vec<_>>();
    dialog.set_remaining(i32::try_from(rows.len()).unwrap_or(i32::MAX));
    dialog.set_conflicts(Rc::new(VecModel::from(rows)).into());
    let weak = dialog.as_weak();
    dialog.on_choose(move |index, choice| {
        if !matches!(choice, 1 | 2) {
            return;
        }
        let (Some(d), Ok(index)) = (weak.upgrade(), usize::try_from(index)) else {
            return;
        };
        let rows = d.get_conflicts();
        if let Some(mut row) = rows.row_data(index) {
            if row.choice == 0 {
                d.set_remaining(d.get_remaining() - 1);
            }
            row.choice = choice;
            rows.set_row_data(index, row);
        }
    });
}
