//! Placeholder tray backend for platforms that do not have one yet.
//!
//! A future macOS (`NSStatusItem`) or Windows (notification-area icon) backend
//! replaces this module behind the same [`super::TrayArgs`] / `TrayHandle` API.

use super::TrayArgs;

pub struct TrayHandle;

impl TrayHandle {
    pub async fn shutdown(self) {}
}

pub async fn spawn(_args: TrayArgs) -> Result<TrayHandle, String> {
    Err("no system-tray backend has been implemented for this platform yet".into())
}
