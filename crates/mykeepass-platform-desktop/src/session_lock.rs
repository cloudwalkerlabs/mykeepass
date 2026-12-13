//! Monitor the current graphical logind session on Linux.

use std::future::poll_fn;

use futures_core::Stream;
use zbus::fdo::PropertiesProxy;
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy, proxy};

const SERVICE: &str = "org.freedesktop.login1";
const SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";

#[proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
trait LoginManager {
    #[zbus(name = "GetSessionByPID")]
    fn get_session_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;

    #[zbus(signal)]
    fn prepare_for_sleep(&self, sleeping: bool) -> zbus::Result<()>;
}

/// Reports whether the current logind session is active, awake, and unlocked.
/// Ending the monitor always revokes any previously granted access.
///
/// # Errors
/// Returns an error if the system bus, logind session, or signal stream fails.
pub async fn watch_session_unlock(mut report: impl FnMut(bool)) -> zbus::Result<()> {
    let mut last = None;
    let result = monitor(|unlocked| {
        if last != Some(unlocked) {
            last = Some(unlocked);
            report(unlocked);
        }
    })
    .await;
    if last == Some(true) {
        report(false);
    }
    result
}

async fn monitor(mut report: impl FnMut(bool)) -> zbus::Result<()> {
    let connection = Connection::system().await?;
    let manager = LoginManagerProxy::new(&connection).await?;
    let path = manager.get_session_by_pid(std::process::id()).await?;
    let session = Proxy::new(&connection, SERVICE, &path, SESSION_INTERFACE).await?;
    let properties = PropertiesProxy::builder(&connection)
        .destination(SERVICE)?
        .path(path.clone())?
        .build()
        .await?;
    let mut owner_changes = session.receive_owner_changed().await?;
    let mut changes = properties.receive_properties_changed().await?;
    let mut locks = session.receive_signal("Lock").await?;
    let mut sleep = manager.receive_prepare_for_sleep().await?;

    let mut locked = session.get_property::<bool>("LockedHint").await?;
    let mut active = session.get_property::<bool>("Active").await?;
    let mut sleeping = manager
        .inner()
        .get_property::<bool>("PreparingForSleep")
        .await?;
    report(!locked && active && !sleeping);
    loop {
        tokio::select! {
            biased;
            _ = poll_fn(|cx| Pin::new(&mut owner_changes).poll_next(cx)) => break,
            lock = poll_fn(|cx| Pin::new(&mut locks).poll_next(cx)) => {
                if lock.is_none() {
                    break;
                }
                locked = true;
            }
            signal = poll_fn(|cx| Pin::new(&mut sleep).poll_next(cx)) => {
                let Some(signal) = signal else { break };
                sleeping = *signal.args()?.sleeping();
            }
            signal = poll_fn(|cx| Pin::new(&mut changes).poll_next(cx)) => {
                let Some(signal) = signal else { break };
                let args = signal.args()?;
                if args.interface_name().as_str() != SESSION_INTERFACE {
                    continue;
                }
                if args.invalidated_properties().iter().any(|name| matches!(*name, "LockedHint" | "Active")) {
                    break;
                }
                if let Some(value) = args.changed_properties().get("LockedHint") {
                    locked = bool::try_from(value).map_err(zbus::Error::Variant)?;
                }
                if let Some(value) = args.changed_properties().get("Active") {
                    active = bool::try_from(value).map_err(zbus::Error::Variant)?;
                }
            }
        }
        report(!locked && active && !sleeping);
    }
    Ok(())
}
