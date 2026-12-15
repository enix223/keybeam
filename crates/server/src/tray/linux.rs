//! Linux tray backend using the StatusNotifierItem D-Bus protocol via `ksni`.
//!
//! Works on stock Ubuntu GNOME (the built-in Ubuntu AppIndicator extension
//! implements StatusNotifierItem), KDE Plasma, XFCE, Cinnamon, and other SNI
//! hosts. It needs a running desktop session and D-Bus, so the server falls back
//! to headless mode when the tray cannot be created.

use std::time::Duration;

use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};
use ksni::{ToolTip, Tray, TrayMethods};
use tokio::sync::mpsc::UnboundedSender;

use super::TrayArgs;
use crate::status::{ConnectionInfo, ServerControl, StatusSnapshot};

const ICON_NAME: &str = "input-keyboard";
const POLL_INTERVAL: Duration = Duration::from_millis(500);

struct KeybeamTray {
    token: String,
    control_tx: UnboundedSender<ServerControl>,
    exit_tx: UnboundedSender<()>,
    snapshot: StatusSnapshot,
    show_token: bool,
}

impl Tray for KeybeamTray {
    // A left click opens the menu instead of being a separate "activate" action.
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "keybeam-server".into()
    }

    fn title(&self) -> String {
        format!("keybeam-server - {}", self.snapshot.server_name)
    }

    fn icon_name(&self) -> String {
        ICON_NAME.into()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            icon_name: ICON_NAME.into(),
            icon_pixmap: Vec::new(),
            title: format!("keybeam-server - {}", self.snapshot.server_name),
            description: format!(
                "{}\nListening on {}",
                connection_line(&self.snapshot.connection),
                self.snapshot.listen_addr
            ),
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let info = |text: String| -> MenuItem<Self> {
            StandardItem {
                label: escape_menu_label(&text),
                enabled: false,
                ..Default::default()
            }
            .into()
        };

        let mut items = vec![
            info(format!("keybeam-server - {}", self.snapshot.server_name)),
            info(connection_line(&self.snapshot.connection)),
            info(format!("Listening on {}", self.snapshot.listen_addr)),
            MenuItem::Separator,
            CheckmarkItem {
                label: "Show shared token".into(),
                checked: self.show_token,
                activate: Box::new(|tray: &mut Self| {
                    tray.show_token = !tray.show_token;
                }),
                ..Default::default()
            }
            .into(),
        ];

        if self.show_token {
            items.push(info(format!("Token: {}", self.token)));
        }

        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Release all held keys and buttons".into(),
                icon_name: "input-keyboard".into(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.control_tx.send(ServerControl::ReleaseAll);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: "Exit keybeam-server".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.exit_tx.send(());
                }),
                ..Default::default()
            }
            .into(),
        );
        items
    }
}

fn connection_line(info: &ConnectionInfo) -> String {
    match info {
        ConnectionInfo::None => "Waiting for a controller".into(),
        ConnectionInfo::Active { name, peer } => format!("Controlled by {name} ({peer})"),
    }
}

/// StatusNotifierItem treats `_` as an access-key marker; double it to show a literal one.
fn escape_menu_label(label: &str) -> String {
    label.replace('_', "__")
}

/// Handle to the running tray service.
pub struct TrayHandle {
    handle: ksni::Handle<KeybeamTray>,
}

impl TrayHandle {
    pub async fn shutdown(self) {
        self.handle.shutdown().await;
    }
}

/// Publishes the tray icon and starts a task that mirrors [`StatusHandle`]
/// changes into the tray so its menu and tooltip stay current.
pub async fn spawn(args: TrayArgs) -> Result<TrayHandle, String> {
    let TrayArgs {
        status,
        token,
        control_tx,
        exit_tx,
    } = args;

    let tray = KeybeamTray {
        snapshot: status.snapshot(),
        token,
        control_tx,
        exit_tx,
        show_token: false,
    };

    let handle = tray
        .spawn()
        .await
        .map_err(|e| format!("could not register the tray icon: {e}"))?;

    let poll_handle = handle.clone();
    tokio::spawn(async move {
        let mut last = status.snapshot();
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if poll_handle.is_closed() {
                break;
            }
            let now = status.snapshot();
            if now != last {
                last = now.clone();
                let updated = poll_handle
                    .update(move |tray: &mut KeybeamTray| {
                        tray.snapshot = now;
                    })
                    .await;
                if updated.is_none() {
                    break;
                }
            }
        }
    });

    Ok(TrayHandle { handle })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_labels_escape_underscores() {
        assert_eq!(escape_menu_label("my_server_token"), "my__server__token");
        assert_eq!(escape_menu_label("plain-token"), "plain-token");
    }

    #[test]
    fn connection_line_describes_both_states() {
        assert_eq!(
            connection_line(&ConnectionInfo::None),
            "Waiting for a controller"
        );
        assert_eq!(
            connection_line(&ConnectionInfo::Active {
                name: "alice".into(),
                peer: "192.168.1.20:51000".into()
            }),
            "Controlled by alice (192.168.1.20:51000)"
        );
    }
}
