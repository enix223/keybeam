//! Placeholder injection backend for platforms that do not have one yet.
//!
//! The server builds and runs on macOS and Windows so that the protocol,
//! session, and listener layers stay portable; only the OS-specific injection
//! backend is missing. A future backend (for example `CGEventPost` on macOS or
//! `SendInput` on Windows) replaces this type via [`super::SystemInjector`].

use std::io::{self, ErrorKind};

use keybeam_protocol::InputEvent;

use super::InputInjector;

pub struct UnsupportedInjector {
    _private: (),
}

impl UnsupportedInjector {
    pub fn new() -> io::Result<Self> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "no input injection backend has been implemented for this platform yet (the Linux uinput backend is available today)",
        ))
    }
}

impl InputInjector for UnsupportedInjector {
    fn apply(&mut self, _event: InputEvent) -> io::Result<()> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "no injection backend",
        ))
    }

    fn release_all(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "no injection backend",
        ))
    }
}
