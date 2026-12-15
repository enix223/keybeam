//! Presentation layer: optional system-tray UI for the server.
//!
//! The tray is platform-specific infrastructure behind a tiny common surface:
//! [`TrayArgs`] in, a [`TrayHandle`] with an async `shutdown` out. Backends:
//!
//! | Platform | Mechanism                              | Status      |
//! |----------|----------------------------------------|-------------|
//! | Linux    | StatusNotifierItem over D-Bus (`ksni`) | implemented |
//! | macOS    | (future, e.g. `tray-icon` / NSStatusItem) | planned  |
//! | Windows  | (future, e.g. `tray-icon`)            | planned     |
//!
//! Nothing in this module knows about sockets or input injection.

use tokio::sync::mpsc::UnboundedSender;

use crate::status::{ServerControl, StatusHandle};

/// Everything a tray backend needs. Channels are unbounded and non-blocking so
/// menu callbacks can use them directly without stalling the desktop shell.
pub struct TrayArgs {
    pub status: StatusHandle,
    pub token: String,
    pub control_tx: UnboundedSender<ServerControl>,
    pub exit_tx: UnboundedSender<()>,
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{spawn, TrayHandle};

#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::{spawn, TrayHandle};
