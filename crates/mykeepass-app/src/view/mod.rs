//! Iced (`tiny-skia`) UI views for `MyKeePass`.

mod inspector;
mod modals;
mod unlock;
pub(crate) mod workspace;

use iced::widget::{button, column, container, stack};
use iced::{Element, Length};

use crate::state::{ActiveModal, Message, MyKeePassApp};
use crate::theme;

/// Stable widget IDs for headless UI tests.
pub mod ids {
    /// Unlock / Create screen: vault file path input.
    pub const UNLOCK_VAULT_PATH: &str = "unlock-vault-path";
    /// Unlock / Create screen: new vault name input (Create mode).
    pub const UNLOCK_VAULT_NAME: &str = "unlock-vault-name";
    /// Unlock / Create screen: master password input.
    pub const UNLOCK_PASSWORD: &str = "unlock-password";
    /// Unlock / Create screen: confirm master password input (Create mode).
    pub const UNLOCK_CONFIRM_PASSWORD: &str = "unlock-confirm-password";
    /// Workspace: live search query input.
    pub const SEARCH: &str = "workspace-search";
    /// Workspace: icon button that opens the new group form.
    pub const NEW_GROUP: &str = "workspace-new-group";
    /// Workspace: icon button that opens the rename group form.
    pub const RENAME_GROUP: &str = "workspace-rename-group";
    /// Workspace: icon button that deletes the selected group.
    pub const DELETE_GROUP: &str = "workspace-delete-group";
    /// Workspace: inline new-subgroup name input.
    pub const NEW_GROUP_NAME: &str = "workspace-new-group-name";
    /// Workspace: inline rename-group input.
    pub const RENAME_GROUP_NAME: &str = "workspace-rename-group-name";
    /// Entry editor: title input.
    pub const DRAFT_TITLE: &str = "draft-title";
    /// Entry editor: username input.
    pub const DRAFT_USERNAME: &str = "draft-username";
    /// Entry editor: password input.
    pub const DRAFT_PASSWORD: &str = "draft-password";
    /// Entry editor: URL input.
    pub const DRAFT_URL: &str = "draft-url";
    /// Entry editor: tags input.
    pub const DRAFT_TAGS: &str = "draft-tags";
    /// Entry editor: notes input.
    pub const DRAFT_NOTES: &str = "draft-notes";
    /// Settings modal: enable automatic WebDAV sync.
    pub const SETTINGS_ENABLE_WEBDAV: &str = "settings-enable-webdav";
    /// Settings modal: WebDAV base URL input.
    pub const SETTINGS_BASE_URL: &str = "settings-base-url";
    /// Settings modal: WebDAV remote path input.
    pub const SETTINGS_REMOTE_PATH: &str = "settings-remote-path";
    /// Settings modal: WebDAV username input.
    pub const SETTINGS_USERNAME: &str = "settings-username";
    /// Settings modal: WebDAV password / token input.
    pub const SETTINGS_SECRET: &str = "settings-secret";
    /// Settings modal: idle auto-lock minutes input.
    pub const SETTINGS_AUTO_LOCK: &str = "settings-auto-lock";
}

/// Renders the root UI element for `app`.
#[must_use]
pub fn root(app: &MyKeePassApp) -> Element<'_, Message> {
    let base: Element<'_, Message> = if !app.startup_ready() {
        let mut content = column![text("Starting MyKeePass…").size(23)].spacing(16);
        if let Some(error) = app.startup_error() {
            content = content
                .push(text(error))
                .push(button("Retry").on_press(Message::RetryStartup));
        } else {
            content = content.push(text("Loading settings…"));
        }
        container(content)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    } else if let Some(snapshot) = &app.snapshot {
        workspace::view(app, snapshot)
    } else {
        unlock::view(app)
    };

    let base_wrapped = container(base)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::canvas_style);

    if let Some(modal) = app.active_modal {
        let overlay = match modal {
            ActiveModal::Generator => modals::generator_modal(app),
            ActiveModal::Settings => modals::settings_modal(app),
        };
        stack![base_wrapped, overlay]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    } else {
        base_wrapped.into()
    }
}

/// Shared readable UI text; icons continue to use their own font.
fn text<'a>(value: impl iced::widget::text::IntoFragment<'a>) -> iced::widget::Text<'a> {
    iced::widget::text(value).font(theme::UI_FONT)
}
