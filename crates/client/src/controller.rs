//! Application layer: connection and capture state machine.
//!
//! This module contains no UI, networking, or OS code. It depends only on the
//! abstractions (ports) [`ConnectionPort`], [`CapturePort`], and [`CaptureOutput`];
//! the infrastructure layer provides the implementations. That keeps the policy
//! testable with fakes and lets new transports or capture backends be added
//! without touching the state machine.

use std::sync::Arc;

use futures::channel::mpsc::UnboundedSender;
use keybeam_protocol::InputEvent;

use crate::capture::{CaptureOutput, CapturePort, CaptureSession};

/// Outbound connection port. Implemented by the TCP transport.
pub trait ConnectionPort: Send + Sync + 'static {
    fn connect(&self, address: String, token: String);
    fn disconnect(&self);
    /// Sends one captured input event to the server.
    fn send_input(&self, event: InputEvent);
    /// Tells the server to release every key and button it thinks is held.
    fn release_all(&self);
}

/// Events produced by the connection infrastructure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkEvent {
    Connected { server_name: String },
    ConnectFailed { reason: String },
    Disconnected { reason: String },
    Stats { events_sent: u64 },
}

/// Events produced by the capture infrastructure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureEvent {
    Started,
    Failed { reason: String },
    Stopped { reason: String },
}

/// Everything the controller reacts to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    Network(NetworkEvent),
    Capture(CaptureEvent),
}

impl From<NetworkEvent> for AppEvent {
    fn from(event: NetworkEvent) -> Self {
        AppEvent::Network(event)
    }
}

impl From<CaptureEvent> for AppEvent {
    fn from(event: CaptureEvent) -> Self {
        AppEvent::Capture(event)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Info,
    Error,
}

/// A user-facing message shown in the UI banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub kind: NoticeKind,
    pub text: String,
}

impl Notice {
    pub fn info(text: impl Into<String>) -> Self {
        Self {
            kind: NoticeKind::Info,
            text: text.into(),
        }
    }

    pub fn error(text: impl Into<String>) -> Self {
        Self {
            kind: NoticeKind::Error,
            text: text.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected {
        server_name: String,
        events_sent: u64,
    },
    Disconnecting,
}

impl ConnectionState {
    pub fn is_connected(&self) -> bool {
        matches!(self, ConnectionState::Connected { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturePhase {
    Idle,
    Starting,
    Active,
    Stopping,
}

/// Adapter that gives the capture infrastructure a narrow view of the
/// application: it can push raw input straight to the connection and raise
/// capture lifecycle events, but it cannot see or change UI state.
struct LiveCaptureOutput {
    connection: Arc<dyn ConnectionPort>,
    events: UnboundedSender<AppEvent>,
}

impl CaptureOutput for LiveCaptureOutput {
    fn input(&self, event: InputEvent) {
        self.connection.send_input(event);
    }

    fn release_all(&self) {
        self.connection.release_all();
    }

    fn notify(&self, event: CaptureEvent) {
        let _ = self.events.unbounded_send(AppEvent::Capture(event));
    }
}

pub struct Controller {
    connection: Arc<dyn ConnectionPort>,
    capture: Arc<dyn CapturePort>,
    capture_output: Arc<dyn CaptureOutput>,
    connection_state: ConnectionState,
    capture_phase: CapturePhase,
    capture_session: Option<Box<dyn CaptureSession>>,
    notice: Option<Notice>,
}

impl Controller {
    pub fn new(
        connection: Arc<dyn ConnectionPort>,
        capture: Arc<dyn CapturePort>,
        events: UnboundedSender<AppEvent>,
    ) -> Self {
        let capture_output: Arc<dyn CaptureOutput> = Arc::new(LiveCaptureOutput {
            connection: Arc::clone(&connection),
            events,
        });
        Self {
            connection,
            capture,
            capture_output,
            connection_state: ConnectionState::Disconnected,
            capture_phase: CapturePhase::Idle,
            capture_session: None,
            notice: None,
        }
    }

    // --- Read-only view state -------------------------------------------------

    pub fn connection(&self) -> &ConnectionState {
        &self.connection_state
    }

    pub fn capture_phase(&self) -> CapturePhase {
        self.capture_phase
    }

    pub fn notice(&self) -> Option<&Notice> {
        self.notice.as_ref()
    }

    /// Whether the capture backend currently has the OS permissions it needs.
    pub fn capture_ready(&self) -> bool {
        self.capture.is_ready()
    }

    // --- User intents ---------------------------------------------------------

    /// Connect when disconnected, disconnect when connected, ignore otherwise.
    pub fn toggle_connection(&mut self, address: &str, token: &str) {
        match self.connection_state {
            ConnectionState::Disconnected => self.connect(address, token),
            ConnectionState::Connected { .. } => self.disconnect(),
            ConnectionState::Connecting | ConnectionState::Disconnecting => {}
        }
    }

    pub fn connect(&mut self, address: &str, token: &str) {
        if !matches!(self.connection_state, ConnectionState::Disconnected) {
            return;
        }
        let address = address.trim();
        if address.is_empty() {
            self.notice = Some(Notice::error(
                "Enter the server's address first, for example 192.168.1.50:47777.",
            ));
            return;
        }
        let token = token.trim();
        if token.is_empty() {
            self.notice = Some(Notice::error(
                "Enter the shared token shown by keybeam-server. Every connection is authenticated and encrypted with it.",
            ));
            return;
        }
        self.notice = None;
        self.connection_state = ConnectionState::Connecting;
        self.connection
            .connect(address.to_string(), token.to_string());
    }

    pub fn disconnect(&mut self) {
        if !matches!(self.connection_state, ConnectionState::Connected { .. }) {
            return;
        }
        // Give local input back before tearing the connection down.
        self.request_capture_stop();
        self.connection_state = ConnectionState::Disconnecting;
        self.connection.disconnect();
    }

    /// Start control when connected and idle; release control when active.
    pub fn toggle_capture(&mut self) {
        if !self.connection_state.is_connected() {
            return;
        }
        match self.capture_phase {
            CapturePhase::Idle => self.start_capture(),
            CapturePhase::Active => self.request_capture_stop(),
            CapturePhase::Starting | CapturePhase::Stopping => {}
        }
    }

    pub fn open_capture_permissions(&self) {
        self.capture.open_permission_settings();
    }

    pub fn dismiss_notice(&mut self) {
        self.notice = None;
    }

    // --- Events from infrastructure ------------------------------------------

    pub fn handle_event(&mut self, event: AppEvent) {
        match event {
            AppEvent::Network(event) => self.handle_network_event(event),
            AppEvent::Capture(event) => self.handle_capture_event(event),
        }
    }

    fn handle_network_event(&mut self, event: NetworkEvent) {
        match event {
            NetworkEvent::Connected { server_name } => {
                if matches!(self.connection_state, ConnectionState::Connecting) {
                    self.connection_state = ConnectionState::Connected {
                        server_name,
                        events_sent: 0,
                    };
                    self.notice = None;
                }
            }
            NetworkEvent::ConnectFailed { reason } => {
                if matches!(self.connection_state, ConnectionState::Connecting) {
                    self.connection_state = ConnectionState::Disconnected;
                    self.notice = Some(Notice::error(reason));
                }
            }
            NetworkEvent::Disconnected { reason } => {
                let was_connected = !matches!(self.connection_state, ConnectionState::Disconnected);
                self.connection_state = ConnectionState::Disconnected;
                self.request_capture_stop();
                if was_connected {
                    self.notice = Some(if reason.starts_with("Disconnected.") {
                        Notice::info("Disconnected from the server.")
                    } else {
                        Notice::error(format!("Connection ended: {reason}"))
                    });
                }
            }
            NetworkEvent::Stats { events_sent } => {
                if let ConnectionState::Connected {
                    events_sent: count, ..
                } = &mut self.connection_state
                {
                    *count = events_sent;
                }
            }
        }
    }

    fn handle_capture_event(&mut self, event: CaptureEvent) {
        match event {
            CaptureEvent::Started => {
                // A stop may have been requested while the tap was being created;
                // in that case stay in Stopping until CaptureStopped arrives.
                if self.capture_phase == CapturePhase::Starting {
                    self.capture_phase = CapturePhase::Active;
                    self.notice = None;
                }
            }
            CaptureEvent::Failed { reason } => {
                self.capture_session = None;
                self.capture_phase = CapturePhase::Idle;
                self.notice = Some(Notice::error(reason));
            }
            CaptureEvent::Stopped { reason } => {
                self.capture_session = None;
                self.capture_phase = CapturePhase::Idle;
                if !reason.is_empty() {
                    self.notice = Some(Notice::info(reason));
                }
            }
        }
    }

    // --- Internal transitions -------------------------------------------------

    fn start_capture(&mut self) {
        match self.capture.start(Arc::clone(&self.capture_output)) {
            Ok(session) => {
                self.capture_session = Some(session);
                self.capture_phase = CapturePhase::Starting;
                self.notice = None;
            }
            Err(reason) => {
                self.capture_phase = CapturePhase::Idle;
                self.notice = Some(Notice::error(reason));
            }
        }
    }

    fn request_capture_stop(&mut self) {
        match self.capture_phase {
            CapturePhase::Starting | CapturePhase::Active => {
                if let Some(session) = &self.capture_session {
                    session.stop();
                }
                self.capture_phase = CapturePhase::Stopping;
            }
            CapturePhase::Stopping | CapturePhase::Idle => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use futures::channel::mpsc::unbounded;

    #[derive(Default)]
    struct FakeConnection {
        log: Mutex<Vec<String>>,
    }

    impl ConnectionPort for FakeConnection {
        fn connect(&self, address: String, token: String) {
            self.log
                .lock()
                .unwrap()
                .push(format!("connect {address} {token}"));
        }
        fn disconnect(&self) {
            self.log.lock().unwrap().push("disconnect".into());
        }
        fn send_input(&self, event: InputEvent) {
            self.log.lock().unwrap().push(format!("input {event:?}"));
        }
        fn release_all(&self) {
            self.log.lock().unwrap().push("release_all".into());
        }
    }

    impl FakeConnection {
        fn entries(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
        fn clear(&self) {
            self.log.lock().unwrap().clear();
        }
    }

    struct FakeSession {
        stops: Arc<AtomicUsize>,
    }

    impl CaptureSession for FakeSession {
        fn stop(&self) {
            self.stops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct FakeCapture {
        ready: bool,
        fail_start: Mutex<Option<String>>,
        starts: AtomicUsize,
        stops: Arc<AtomicUsize>,
        output: Mutex<Option<Arc<dyn CaptureOutput>>>,
    }

    impl FakeCapture {
        fn ready() -> Arc<Self> {
            Arc::new(Self {
                ready: true,
                fail_start: Mutex::new(None),
                starts: AtomicUsize::new(0),
                stops: Arc::new(AtomicUsize::new(0)),
                output: Mutex::new(None),
            })
        }
    }

    impl CapturePort for FakeCapture {
        fn is_ready(&self) -> bool {
            self.ready
        }
        fn start(&self, output: Arc<dyn CaptureOutput>) -> Result<Box<dyn CaptureSession>, String> {
            if let Some(reason) = self.fail_start.lock().unwrap().clone() {
                return Err(reason);
            }
            self.starts.fetch_add(1, Ordering::SeqCst);
            *self.output.lock().unwrap() = Some(output);
            Ok(Box::new(FakeSession {
                stops: Arc::clone(&self.stops),
            }))
        }
        fn open_permission_settings(&self) {}
    }

    struct Harness {
        controller: Controller,
        connection: Arc<FakeConnection>,
    }

    fn harness(capture: Arc<FakeCapture>) -> Harness {
        let connection = Arc::new(FakeConnection::default());
        let (events_tx, _events_rx) = unbounded();
        let controller = Controller::new(
            Arc::clone(&connection) as Arc<dyn ConnectionPort>,
            capture as Arc<dyn CapturePort>,
            events_tx,
        );
        Harness {
            controller,
            connection,
        }
    }

    fn connect(h: &mut Harness) {
        h.controller
            .toggle_connection("192.168.1.50:47777", "secret");
        h.controller.handle_event(
            NetworkEvent::Connected {
                server_name: "ubuntu".into(),
            }
            .into(),
        );
        assert!(h.controller.connection().is_connected());
    }

    fn start_capture(h: &mut Harness) {
        h.controller.toggle_capture();
        assert_eq!(h.controller.capture_phase(), CapturePhase::Starting);
        h.controller.handle_event(CaptureEvent::Started.into());
        assert_eq!(h.controller.capture_phase(), CapturePhase::Active);
    }

    #[test]
    fn empty_address_is_rejected_without_touching_the_transport() {
        let mut h = harness(FakeCapture::ready());
        h.controller.toggle_connection("   ", "secret");
        assert_eq!(h.controller.connection(), &ConnectionState::Disconnected);
        assert_eq!(h.controller.notice().unwrap().kind, NoticeKind::Error);
        assert!(h.connection.entries().is_empty());
    }

    #[test]
    fn empty_token_is_rejected_without_touching_the_transport() {
        let mut h = harness(FakeCapture::ready());
        h.controller.toggle_connection("192.168.1.50", "   ");
        assert_eq!(h.controller.connection(), &ConnectionState::Disconnected);
        let notice = h.controller.notice().unwrap();
        assert_eq!(notice.kind, NoticeKind::Error);
        assert!(notice.text.contains("shared token"));
        assert!(h.connection.entries().is_empty());
    }

    #[test]
    fn connect_then_connected_then_stats() {
        let mut h = harness(FakeCapture::ready());
        h.controller.toggle_connection(" 192.168.1.50 ", " secret ");
        assert_eq!(h.controller.connection(), &ConnectionState::Connecting);
        assert_eq!(h.connection.entries(), vec!["connect 192.168.1.50 secret"]);

        h.controller.handle_event(
            NetworkEvent::Connected {
                server_name: "ubuntu".into(),
            }
            .into(),
        );
        assert_eq!(
            h.controller.connection(),
            &ConnectionState::Connected {
                server_name: "ubuntu".into(),
                events_sent: 0
            }
        );

        h.controller
            .handle_event(NetworkEvent::Stats { events_sent: 42 }.into());
        assert_eq!(
            h.controller.connection(),
            &ConnectionState::Connected {
                server_name: "ubuntu".into(),
                events_sent: 42
            }
        );
    }

    #[test]
    fn failed_connect_returns_to_disconnected_with_an_error() {
        let mut h = harness(FakeCapture::ready());
        h.controller.toggle_connection("ubuntu", "secret");
        h.controller.handle_event(
            NetworkEvent::ConnectFailed {
                reason: "Connection refused".into(),
            }
            .into(),
        );
        assert_eq!(h.controller.connection(), &ConnectionState::Disconnected);
        assert_eq!(h.controller.notice().unwrap().text, "Connection refused");
    }

    #[test]
    fn capture_requires_a_connected_server() {
        let capture = FakeCapture::ready();
        let mut h = harness(Arc::clone(&capture));
        h.controller.toggle_capture();
        assert_eq!(h.controller.capture_phase(), CapturePhase::Idle);
        assert_eq!(capture.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn capture_start_failure_is_reported_and_stays_idle() {
        let capture = Arc::new(FakeCapture {
            ready: false,
            fail_start: Mutex::new(Some("Permission denied".into())),
            starts: AtomicUsize::new(0),
            stops: Arc::new(AtomicUsize::new(0)),
            output: Mutex::new(None),
        });
        let mut h = harness(Arc::clone(&capture));
        connect(&mut h);
        h.controller.toggle_capture();
        assert_eq!(h.controller.capture_phase(), CapturePhase::Idle);
        assert_eq!(h.controller.notice().unwrap().text, "Permission denied");
        // A failed start leaves the controller usable once the cause is fixed.
        *capture.fail_start.lock().unwrap() = None;
        h.controller.toggle_capture();
        assert_eq!(h.controller.capture_phase(), CapturePhase::Starting);
    }

    #[test]
    fn capture_thread_gets_a_narrow_output_adapter() {
        let capture = FakeCapture::ready();
        let mut h = harness(Arc::clone(&capture));
        connect(&mut h);
        start_capture(&mut h);

        let output = capture.output.lock().unwrap().clone().unwrap();
        h.connection.clear();
        output.input(InputEvent::MouseMove { dx: 3, dy: -4 });
        output.release_all();
        assert_eq!(
            h.connection.entries(),
            vec!["input MouseMove { dx: 3, dy: -4 }", "release_all"]
        );
    }

    #[test]
    fn disconnect_stops_capture_and_ignores_late_capture_events() {
        let capture = FakeCapture::ready();
        let mut h = harness(Arc::clone(&capture));
        connect(&mut h);
        start_capture(&mut h);

        h.controller.toggle_connection("unused", "unused");
        assert_eq!(h.controller.capture_phase(), CapturePhase::Stopping);
        assert_eq!(h.controller.connection(), &ConnectionState::Disconnecting);
        assert_eq!(capture.stops.load(Ordering::SeqCst), 1);
        assert!(h.connection.entries().contains(&"disconnect".to_string()));

        h.controller.handle_event(
            NetworkEvent::Disconnected {
                reason: "Disconnected.".into(),
            }
            .into(),
        );
        assert_eq!(h.controller.connection(), &ConnectionState::Disconnected);
        // Still Stopping until the capture thread confirms the tap is gone.
        assert_eq!(h.controller.capture_phase(), CapturePhase::Stopping);

        h.controller.handle_event(
            CaptureEvent::Stopped {
                reason: "Capture stopped.".into(),
            }
            .into(),
        );
        assert_eq!(h.controller.capture_phase(), CapturePhase::Idle);
        assert!(h.controller.notice().is_some());
    }

    #[test]
    fn stop_requested_while_starting_waits_for_capture_to_stop() {
        let capture = FakeCapture::ready();
        let mut h = harness(Arc::clone(&capture));
        connect(&mut h);
        h.controller.toggle_capture();
        assert_eq!(h.controller.capture_phase(), CapturePhase::Starting);

        // Disconnect arrives before the tap has reported Started.
        h.controller.handle_event(
            NetworkEvent::Disconnected {
                reason: "Server closed the connection.".into(),
            }
            .into(),
        );
        assert_eq!(h.controller.capture_phase(), CapturePhase::Stopping);
        assert_eq!(capture.stops.load(Ordering::SeqCst), 1);

        // The tap finishes starting: it must NOT become Active.
        h.controller.handle_event(CaptureEvent::Started.into());
        assert_eq!(h.controller.capture_phase(), CapturePhase::Stopping);

        h.controller.handle_event(
            CaptureEvent::Stopped {
                reason: String::new(),
            }
            .into(),
        );
        assert_eq!(h.controller.capture_phase(), CapturePhase::Idle);
    }

    #[test]
    fn capture_failure_while_stopping_clears_the_session() {
        let capture = FakeCapture::ready();
        let mut h = harness(Arc::clone(&capture));
        connect(&mut h);
        start_capture(&mut h);
        h.controller.toggle_capture(); // request stop -> Stopping
        assert_eq!(h.controller.capture_phase(), CapturePhase::Stopping);
        h.controller.handle_event(
            CaptureEvent::Failed {
                reason: "tap disappeared".into(),
            }
            .into(),
        );
        assert_eq!(h.controller.capture_phase(), CapturePhase::Idle);
        assert_eq!(h.controller.notice().unwrap().text, "tap disappeared");
    }

    #[test]
    fn toggling_capture_again_after_release_restarts_it() {
        let capture = FakeCapture::ready();
        let mut h = harness(Arc::clone(&capture));
        connect(&mut h);
        start_capture(&mut h);
        h.controller.toggle_capture(); // release
        assert_eq!(h.controller.capture_phase(), CapturePhase::Stopping);
        h.controller.handle_event(
            CaptureEvent::Stopped {
                reason: String::new(),
            }
            .into(),
        );
        assert_eq!(h.controller.capture_phase(), CapturePhase::Idle);

        start_capture(&mut h);
        assert_eq!(capture.starts.load(Ordering::SeqCst), 2);
    }
}
