//! Shared server status and control vocabulary.
//!
//! The transport layer publishes connection state here; presentation layers
//! (the tray) read it without depending on sockets, and send [`ServerControl`]
//! requests back to the core without depending on injection details.

use std::sync::{Arc, Mutex};

/// Who, if anyone, is currently controlling the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionInfo {
    None,
    Active { name: String, peer: String },
}

/// A consistent view of the server for UI surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub server_name: String,
    pub listen_addr: String,
    pub connection: ConnectionInfo,
}

/// Thread-safe handle used by the core to publish status and by the UI to read it.
#[derive(Clone)]
pub struct StatusHandle {
    inner: Arc<Mutex<StatusSnapshot>>,
}

impl StatusHandle {
    pub fn new(server_name: impl Into<String>, listen_addr: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(StatusSnapshot {
                server_name: server_name.into(),
                listen_addr: listen_addr.into(),
                connection: ConnectionInfo::None,
            })),
        }
    }

    pub fn snapshot(&self) -> StatusSnapshot {
        self.lock().clone()
    }

    pub fn set_connected(&self, name: impl Into<String>, peer: impl Into<String>) {
        self.lock().connection = ConnectionInfo::Active {
            name: name.into(),
            peer: peer.into(),
        };
    }

    /// Clears the active-connection status only if it still belongs to `peer`.
    ///
    /// This makes cleanup safe after the busy gate has already been released: a
    /// new controller may have connected in the meantime, and the finishing
    /// session must not wipe its status.
    pub fn clear_connection(&self, peer: &str) {
        let mut snapshot = self.lock();
        if matches!(
            &snapshot.connection,
            ConnectionInfo::Active { peer: active, .. } if active == peer
        ) {
            snapshot.connection = ConnectionInfo::None;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StatusSnapshot> {
        // Status updates are tiny and never panic while holding the lock, but stay
        // usable even if a writer panicked.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Requests the presentation layer can make of the running server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerControl {
    /// Release every key and mouse button the injector currently holds.
    ReleaseAll,
}
