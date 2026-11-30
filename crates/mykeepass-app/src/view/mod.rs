//! Iced (`tiny-skia`) UI views for `MyKeePass`.

mod inspector;
mod modals;
mod unlock;
mod workspace;

use iced::widget::{container, stack};
use iced::{Element, Length};

use crate::state::{ActiveModal, Message, MyKeePassApp};
use crate::theme;

/// Renders the root UI element for `app`.
#[must_use]
pub fn root(app: &MyKeePassApp) -> Element<'_, Message> {
    let base: Element<'_, Message> = if let Some(snapshot) = &app.snapshot {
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
