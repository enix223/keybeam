use std::sync::Arc;

use super::{CaptureOutput, CapturePort, CaptureSession};

/// Stub backend for platforms where global capture is not implemented.
pub struct SystemCapture;

impl SystemCapture {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SystemCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl CapturePort for SystemCapture {
    fn is_ready(&self) -> bool {
        true
    }

    fn start(&self, _output: Arc<dyn CaptureOutput>) -> Result<Box<dyn CaptureSession>, String> {
        Err("Global input capture is only implemented on macOS. Run keybeam-client on the Mac that should control the server.".into())
    }

    fn open_permission_settings(&self) {}
}
