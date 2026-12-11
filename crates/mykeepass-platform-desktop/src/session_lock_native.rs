//! Monitor native desktop lock and power notifications on macOS and Windows.

use std::sync::Arc;

use rightkit_power::{Event, Power};
use tokio::sync::Notify;

/// Reports whether the OS session is unlocked. Windows waits for an actual
/// unlock event because the notification adapter has no initial lock state.
///
/// # Errors
/// Returns an error if the monitor worker fails to start.
pub async fn watch_session_unlock(
    mut report: impl FnMut(bool),
) -> Result<(), tokio::task::JoinError> {
    let changes = Arc::new(Notify::new());
    let wake = Arc::clone(&changes);
    let power =
        tokio::task::spawn_blocking(move || Power::spawn(move || wake.notify_one())).await?;

    #[cfg(target_os = "macos")]
    // The macOS adapter registers its observers during construction. A newly
    // started process has no cached key and only a successful vault unlock can
    // populate the cache.
    report(true);

    loop {
        changes.notified().await;
        for event in power.events() {
            match event {
                Event::Locked => report(false),
                Event::Unlocked => report(true),
                Event::Suspending(ack) | Event::EndingSession(ack) => {
                    report(false);
                    ack.done();
                }
                Event::Resumed => {}
            }
        }
    }
}
