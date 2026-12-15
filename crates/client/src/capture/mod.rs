//! Capture layer ports and platform selection.
//!
//! The application only knows the [`CapturePort`], [`CaptureSession`], and
//! [`CaptureOutput`] abstractions. The macOS implementation (`macos.rs`) lives
//! behind the same interface as the unsupported-platform stub, so swapping or
//! adding backends never touches the controller or the UI.

use std::sync::Arc;

use keybeam_protocol::InputEvent;

use crate::controller::CaptureEvent;

/// Factory for OS-level input capture.
pub trait CapturePort: Send + Sync + 'static {
    /// Whether the OS permissions needed to capture input are currently granted.
    fn is_ready(&self) -> bool;

    /// Starts capturing. On success the returned session receives all captured
    /// input and the thread reports lifecycle changes through `output`.
    fn start(&self, output: Arc<dyn CaptureOutput>) -> Result<Box<dyn CaptureSession>, String>;

    /// Opens the OS permission UI, when the platform has one.
    fn open_permission_settings(&self);
}

/// A running capture. Calling [`stop`](CaptureSession::stop) is idempotent and
/// non-blocking; the capture thread announces completion with
/// `CaptureEvent::Stopped`.
pub trait CaptureSession: Send + Sync {
    fn stop(&self);
}

/// Narrow output interface given to the capture backend. Segregating this from
/// the connection and the controller keeps captured input off the UI thread and
/// hides unrelated concerns from the backend.
pub trait CaptureOutput: Send + Sync {
    /// Sends a captured input event to the server.
    fn input(&self, event: InputEvent);
    /// Asks the server to release all held keys and buttons.
    fn release_all(&self);
    /// Reports a capture lifecycle event to the controller.
    fn notify(&self, event: CaptureEvent);
}

/// Name of the emergency hotkey that ends capture on macOS.
pub const RELEASE_HOTKEY_LABEL: &str = "Ctrl+Option+Esc";

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::SystemCapture;

#[cfg(not(target_os = "macos"))]
mod unsupported;
#[cfg(not(target_os = "macos"))]
pub use unsupported::SystemCapture;
