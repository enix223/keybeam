//! Injection port: the abstraction the session layer uses to perform input.
//!
//! The application layer never sees uinput, evdev, CGEventPost, or SendInput;
//! it only depends on [`InputInjector`]. Each platform provides one backend
//! implementing that trait, and [`SystemInjector`] selects the backend for the
//! current target at compile time:
//!
//! | Server platform | Backend        | Status      |
//! |-----------------|----------------|-------------|
//! | Linux           | `uinput.rs`    | implemented |
//! | macOS           | (future)       | planned     |
//! | Windows         | (future)       | planned     |
//!
//! Adding a backend means creating a module that implements [`InputInjector`]
//! and wiring it into [`SystemInjector`]; the protocol, session, and listener
//! layers stay untouched.

use std::io;

use keybeam_protocol::InputEvent;

/// Platform input backend.
pub trait InputInjector: Send {
    /// Applies one protocol event. Implementations should be idempotent for
    /// duplicate key presses/releases.
    fn apply(&mut self, event: InputEvent) -> io::Result<()>;

    /// Releases every key and button currently held, whatever the state.
    fn release_all(&mut self) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
mod uinput;
#[cfg(target_os = "linux")]
pub use uinput::UinputInjector as SystemInjector;

#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::UnsupportedInjector as SystemInjector;
