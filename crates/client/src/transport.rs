//! Infrastructure layer: TCP transport implementing the application's
//! [`ConnectionPort`].
//!
//! A single background thread owns the TCP connection and runs a handshake,
//! heartbeat (Ping/Pong), and the write loop. The UI and the capture thread
//! enqueue commands on an `mpsc` channel; the thread reports state changes
//! through the shared event channel as [`AppEvent::Network`] values.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use futures::channel::mpsc::UnboundedSender;
use keybeam_protocol::{
    auth_proof, derive_session_keys, encode_frame, try_decode_frame, AeadCodec, ClientHandshake,
    ClientMessage, FrameError, InputEvent, ServerHandshake, ServerMessage, DEFAULT_PORT, NONCE_LEN,
    PROTOCOL_VERSION,
};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::controller::{AppEvent, ConnectionPort, NetworkEvent};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const SESSION_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Send a Ping this often while connected.
const PING_INTERVAL: Duration = Duration::from_secs(2);
/// The server must answer with a Pong within this window. The server uses the
/// same grace period for client pings, so a dead link releases held keys quickly.
const PEER_TIMEOUT: Duration = Duration::from_secs(8);
const STATS_INTERVAL: Duration = Duration::from_secs(1);

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Internal commands for the network thread.
#[derive(Debug)]
enum NetCommand {
    Connect {
        address: String,
        token: String,
    },
    Disconnect,
    Input(InputEvent),
    ReleaseAll,
    /// Reader thread -> network thread: the server went away or went silent.
    PeerClosed {
        session_id: u64,
        reason: String,
    },
}

/// Handle to the network thread. Cheap to clone; clones share the same thread.
#[derive(Clone)]
pub struct TcpTransport {
    cmd_tx: Sender<NetCommand>,
}

impl TcpTransport {
    /// Starts the network thread and returns its command handle. Events are
    /// delivered to `events` as [`AppEvent::Network`].
    pub fn spawn(events: UnboundedSender<AppEvent>) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let reader_tx = cmd_tx.clone();
        let spawned = thread::Builder::new()
            .name("keybeam-net".into())
            .spawn(move || network_loop(cmd_rx, reader_tx, events));
        if let Err(err) = spawned {
            eprintln!("keybeam-client: could not start network thread: {err}");
        }
        Self { cmd_tx }
    }

    fn send(&self, command: NetCommand) {
        // A closed channel means the network thread is gone; the UI surfaces the
        // resulting timeout/close through normal events.
        let _ = self.cmd_tx.send(command);
    }
}

impl ConnectionPort for TcpTransport {
    fn connect(&self, address: String, token: String) {
        self.send(NetCommand::Connect { address, token });
    }

    fn disconnect(&self) {
        self.send(NetCommand::Disconnect);
    }

    fn send_input(&self, event: InputEvent) {
        self.send(NetCommand::Input(event));
    }

    fn release_all(&self) {
        self.send(NetCommand::ReleaseAll);
    }
}

fn emit(events: &UnboundedSender<AppEvent>, event: NetworkEvent) {
    let _ = events.unbounded_send(AppEvent::Network(event));
}

fn network_loop(
    cmd_rx: Receiver<NetCommand>,
    reader_tx: Sender<NetCommand>,
    events: UnboundedSender<AppEvent>,
) {
    loop {
        // While disconnected, only Connect matters.
        let (address, token) = loop {
            match cmd_rx.recv() {
                Ok(NetCommand::Connect { address, token }) => break (address, token),
                Ok(_) => continue,
                Err(_) => return, // UI is gone
            }
        };

        let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        let connected = match connect(&address, &token, session_id, &reader_tx) {
            Ok(connected) => connected,
            Err(reason) => {
                emit(&events, NetworkEvent::ConnectFailed { reason });
                continue;
            }
        };

        emit(
            &events,
            NetworkEvent::Connected {
                server_name: connected.server_name,
            },
        );

        let exit = run_session(connected.session, &cmd_rx, &events);
        emit(
            &events,
            NetworkEvent::Disconnected {
                reason: exit.reason,
            },
        );
        if exit.channel_closed {
            return;
        }
    }
}

struct Connected {
    session: Session,
    server_name: String,
}

struct Session {
    id: u64,
    stream: TcpStream,
    /// Encrypts/authenticates every frame sent after the handshake.
    send_codec: AeadCodec,
    closing: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    events_sent: u64,
    last_ping: Instant,
    last_stats: Instant,
}

impl Session {
    /// Stops the reader thread and closes the socket. Safe to call more than once.
    fn shutdown(&mut self) {
        self.closing.store(true, Ordering::SeqCst);
        let _ = self.stream.shutdown(Shutdown::Both);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

struct SessionExit {
    reason: String,
    channel_closed: bool,
}

fn run_session(
    mut session: Session,
    cmd_rx: &Receiver<NetCommand>,
    events: &UnboundedSender<AppEvent>,
) -> SessionExit {
    loop {
        let now = Instant::now();
        let next_tick =
            (session.last_ping + PING_INTERVAL).min(session.last_stats + STATS_INTERVAL);
        let wait = next_tick.saturating_duration_since(now);

        let mut end_reason: Option<String> = None;
        let mut channel_closed = false;

        match cmd_rx.recv_timeout(wait) {
            Ok(NetCommand::Disconnect) => {
                end_reason = Some("Disconnected.".into());
            }
            Ok(NetCommand::PeerClosed { session_id, reason }) => {
                if session_id == session.id {
                    end_reason = Some(reason);
                }
            }
            Ok(NetCommand::Input(event)) => {
                session.events_sent += 1;
                if let Err(reason) = send_message(
                    &mut session.stream,
                    &mut session.send_codec,
                    &ClientMessage::Input(event),
                ) {
                    end_reason = Some(reason);
                }
            }
            Ok(NetCommand::ReleaseAll) => {
                if let Err(reason) = send_message(
                    &mut session.stream,
                    &mut session.send_codec,
                    &ClientMessage::ReleaseAll,
                ) {
                    end_reason = Some(reason);
                }
            }
            // A Connect while already connected is a UI bug; ignore it.
            Ok(NetCommand::Connect { .. }) => {}
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                end_reason = Some("Client shutting down.".into());
                channel_closed = true;
            }
        }

        if let Some(reason) = end_reason {
            session.shutdown();
            return SessionExit {
                reason,
                channel_closed,
            };
        }

        let now = Instant::now();
        if now >= session.last_ping + PING_INTERVAL {
            if let Err(reason) = send_message(
                &mut session.stream,
                &mut session.send_codec,
                &ClientMessage::Ping,
            ) {
                session.shutdown();
                return SessionExit {
                    reason,
                    channel_closed: false,
                };
            }
            session.last_ping = now;
        }
        if now >= session.last_stats + STATS_INTERVAL {
            emit(
                events,
                NetworkEvent::Stats {
                    events_sent: session.events_sent,
                },
            );
            session.last_stats = now;
        }
    }
}

/// Connects, performs the handshake, and starts the reader thread.
fn connect(
    address: &str,
    token: &str,
    session_id: u64,
    reader_tx: &Sender<NetCommand>,
) -> Result<Connected, String> {
    let (host, port) = split_address(address)?;

    let targets: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("Could not resolve \"{host}\": {e}"))?
        .collect();
    if targets.is_empty() {
        return Err(format!("Could not resolve \"{host}\" to any address."));
    }

    let mut last_error = None;
    let mut stream = None;
    for target in &targets {
        match TcpStream::connect_timeout(target, CONNECT_TIMEOUT) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_error = Some(format_connect_error(*target, &e)),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        last_error.unwrap_or_else(|| format!("Could not connect to {host}:{port}."))
    })?;

    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).ok();
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT)).ok();

    let mut client_nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut client_nonce);

    write_handshake(
        &mut stream,
        &ClientHandshake::Hello {
            version: PROTOCOL_VERSION,
            client_name: local_client_name(),
            nonce: client_nonce,
        },
    )?;

    let mut buf = Vec::new();

    // The server always challenges; the proof is computed over both nonces.
    let server_nonce = match read_handshake(&mut stream, &mut buf)? {
        ServerHandshake::Challenge { nonce } => nonce,
        ServerHandshake::Denied { reason } => return Err(reason),
        ServerHandshake::Welcome { .. } => {
            return Err("Handshake failed: the server did not ask for authentication. Is keybeam-server up to date?".into());
        }
    };

    let proof = auth_proof(token, &client_nonce, &server_nonce);
    write_handshake(&mut stream, &ClientHandshake::Auth { proof })?;

    let server_name = match read_handshake(&mut stream, &mut buf)? {
        ServerHandshake::Welcome { server_name } => sanitize_display(&server_name, "server"),
        ServerHandshake::Denied { reason } => return Err(reason),
        ServerHandshake::Challenge { .. } => {
            return Err("Handshake failed: the server sent an unexpected second challenge.".into());
        }
    };

    // From here on every frame is encrypted and authenticated with keys bound to
    // both nonces and the shared token.
    let keys = derive_session_keys(token, &client_nonce, &server_nonce);
    let send_codec = keys.client_sender();
    let recv_codec = keys.client_receiver();

    stream.set_write_timeout(Some(SESSION_WRITE_TIMEOUT)).ok();
    stream.set_read_timeout(Some(PEER_TIMEOUT)).ok();

    let mut read_stream = stream
        .try_clone()
        .map_err(|e| format!("Could not set up the connection reader: {e}"))?;

    let closing = Arc::new(AtomicBool::new(false));
    let reader_closing = Arc::clone(&closing);
    let peer_tx = reader_tx.clone();
    let reader = thread::Builder::new()
        .name("keybeam-net-rx".into())
        .spawn(move || {
            let reason = read_server_messages(&mut read_stream, recv_codec, buf);
            if !reader_closing.load(Ordering::SeqCst) {
                let _ = peer_tx.send(NetCommand::PeerClosed { session_id, reason });
            }
        })
        .map_err(|e| format!("Could not start the connection reader: {e}"))?;

    let now = Instant::now();
    Ok(Connected {
        server_name,
        session: Session {
            id: session_id,
            stream,
            send_codec,
            closing,
            reader: Some(reader),
            events_sent: 0,
            last_ping: now,
            last_stats: now,
        },
    })
}

/// Reader thread body: decrypts server frames, waits for `Pong`, and returns
/// why the link ended.
fn read_server_messages(stream: &mut TcpStream, mut codec: AeadCodec, mut buf: Vec<u8>) -> String {
    loop {
        match read_encrypted_sync::<_, ServerMessage>(stream, &mut codec, &mut buf) {
            Ok(Some(ServerMessage::Pong)) => continue,
            Ok(None) => return "The server closed the connection.".into(),
            Err(FrameError::Io(e)) if e.kind() == ErrorKind::Interrupted => continue,
            Err(FrameError::Io(e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                return "The server stopped responding.".into();
            }
            Err(FrameError::Io(e)) => return format!("Connection lost: {e}"),
            Err(e) => return format!("Connection security error: {e}"),
        }
    }
}

fn read_handshake(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<ServerHandshake, String> {
    match read_frame_sync::<_, ServerHandshake>(stream, buf) {
        Ok(Some(message)) => Ok(message),
        Ok(None) => Err("The server closed the connection during the handshake.".into()),
        Err(err) => Err(match &err {
            FrameError::Io(e)
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                "Timed out waiting for the server to answer the handshake.".into()
            }
            FrameError::Io(e) if e.kind() == ErrorKind::ConnectionReset => {
                "The server reset the connection during the handshake.".into()
            }
            _ => format!("Handshake failed: {err}"),
        }),
    }
}

fn write_handshake(stream: &mut TcpStream, message: &ClientHandshake) -> Result<(), String> {
    write_frame_sync(stream, message).map_err(|err| match &err {
        FrameError::Io(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            "Timed out sending the handshake.".into()
        }
        _ => format!("Could not send the handshake: {err}"),
    })
}

fn send_message(
    stream: &mut TcpStream,
    codec: &mut AeadCodec,
    message: &ClientMessage,
) -> Result<(), String> {
    write_encrypted_sync(stream, codec, message).map_err(|err| match &err {
        FrameError::Io(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            "Sending to the server timed out.".into()
        }
        FrameError::Io(e) => format!("Connection lost while sending: {e}"),
        FrameError::Crypto(e) => format!("Session security error: {e}"),
        _ => format!("Could not encode message: {err}"),
    })
}

fn write_frame_sync<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), FrameError> {
    let frame = encode_frame(value)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

fn write_encrypted_sync<W: Write, T: Serialize>(
    writer: &mut W,
    codec: &mut AeadCodec,
    value: &T,
) -> Result<(), FrameError> {
    let frame = codec.seal(value)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Reads bytes until one complete encrypted frame is available, then decrypts it.
fn read_encrypted_sync<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    codec: &mut AeadCodec,
    buf: &mut Vec<u8>,
) -> Result<Option<T>, FrameError> {
    loop {
        if let Some(value) = codec.open::<T>(buf)? {
            return Ok(Some(value));
        }
        let mut chunk = [0u8; 1024];
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::Decode(
                    "connection closed in the middle of a frame".into(),
                ))
            };
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

/// Reads bytes until one complete frame is available, then decodes it.
/// Returns `Ok(None)` on a clean EOF at a frame boundary.
fn read_frame_sync<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<T>, FrameError> {
    loop {
        if let Some(value) = try_decode_frame::<T>(buf)? {
            return Ok(Some(value));
        }
        let mut chunk = [0u8; 1024];
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::Decode(
                    "connection closed in the middle of a frame".into(),
                ))
            };
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

/// Splits `host`, `host:port`, `[v6]`, or `[v6]:port` into host and port.
fn split_address(input: &str) -> Result<(String, u16), String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("Enter the server's address first (for example 192.168.1.50:47777).".into());
    }

    if let Some(rest) = input.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err("Malformed IPv6 address: missing ']'.".into());
        };
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("\"{p}\" is not a valid port."))?,
            None if tail.is_empty() => DEFAULT_PORT,
            None => return Err("Unexpected text after ']' in the address.".into()),
        };
        if host.is_empty() {
            return Err("Enter the server's address first.".into());
        }
        return Ok((host.to_string(), port));
    }

    // Exactly one colon means host:port; zero or 2+ means a bare host (or bare IPv6).
    if input.matches(':').count() == 1 {
        let (host, port) = input.rsplit_once(':').unwrap();
        let port = if port.is_empty() {
            DEFAULT_PORT
        } else {
            port.parse::<u16>()
                .map_err(|_| format!("\"{port}\" is not a valid port."))?
        };
        if host.is_empty() {
            return Err("Enter the server's host name or IP first.".into());
        }
        return Ok((host.to_string(), port));
    }

    Ok((input.to_string(), DEFAULT_PORT))
}

fn format_connect_error(target: SocketAddr, err: &io::Error) -> String {
    match err.kind() {
        ErrorKind::ConnectionRefused => format!(
            "Connection refused by {target}. Is keybeam-server running on that machine?"
        ),
        ErrorKind::TimedOut => format!(
            "Connection to {target} timed out. Check the address, the firewall, and that both machines are on the same LAN."
        ),
        _ => format!("Could not connect to {target}: {err}"),
    }
}

fn local_client_name() -> String {
    let raw = match std::env::var("USER") {
        Ok(user) if !user.is_empty() => format!("{user}-client"),
        _ => "keybeam-client".to_string(),
    };
    sanitize_name(&raw)
}

fn sanitize_name(raw: &str) -> String {
    sanitize_display(raw, "keybeam-client")
}

/// Keeps display/log text to bounded printable ASCII with a fallback.
fn sanitize_display(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(48)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_parsing_accepts_common_forms() {
        assert_eq!(
            split_address("192.168.1.5").unwrap(),
            ("192.168.1.5".into(), 47_777)
        );
        assert_eq!(
            split_address(" 192.168.1.5:9000 ").unwrap(),
            ("192.168.1.5".into(), 9000)
        );
        assert_eq!(
            split_address("ubuntu.local").unwrap(),
            ("ubuntu.local".into(), 47_777)
        );
        assert_eq!(
            split_address("ubuntu.local:").unwrap(),
            ("ubuntu.local".into(), 47_777)
        );
        assert_eq!(
            split_address("[fe80::1]").unwrap(),
            ("fe80::1".into(), 47_777)
        );
        assert_eq!(
            split_address("[fe80::1]:1234").unwrap(),
            ("fe80::1".into(), 1234)
        );
        assert_eq!(
            split_address("fe80::1").unwrap(),
            ("fe80::1".into(), 47_777)
        );
    }

    #[test]
    fn address_parsing_rejects_bad_input() {
        assert!(split_address("   ").is_err());
        assert!(split_address("host:notaport").is_err());
        assert!(split_address(":47777").is_err());
        assert!(split_address("[fe80::1").is_err());
    }

    #[test]
    fn names_are_scrubbed_for_logs() {
        assert_eq!(sanitize_name("alice\x1b[31m\n"), "alice[31m");
        assert_eq!(sanitize_name(""), "keybeam-client");
        assert_eq!(sanitize_display("  \x1b \n", "server"), "server");
        assert_eq!(sanitize_display("my-ubuntu\n", "server"), "my-ubuntu");
    }

    // --- Loopback integration tests: real TCP + threads + protocol crypto -----------------

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    use futures::channel::mpsc::{unbounded, UnboundedReceiver};
    use keybeam_protocol::{
        auth_proof, derive_session_keys, verify_proof, AeadCodec, ServerHandshake, SessionKeys,
    };

    const MOCK_TOKEN: &str = "integration-token";

    fn send_plain(stream: &mut TcpStream, message: &impl Serialize) {
        stream.write_all(&encode_frame(message).unwrap()).unwrap();
    }

    fn read_plain<T: DeserializeOwned>(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<T> {
        loop {
            match try_decode_frame::<T>(buf) {
                Ok(Some(value)) => return Some(value),
                Ok(None) => {}
                Err(e) => panic!("mock server: plaintext decode failed: {e}"),
            }
            let mut chunk = [0u8; 1024];
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn read_encrypted<T: DeserializeOwned>(
        stream: &mut TcpStream,
        codec: &mut AeadCodec,
        buf: &mut Vec<u8>,
    ) -> Option<T> {
        loop {
            match codec.open::<T>(buf) {
                Ok(Some(value)) => return Some(value),
                Ok(None) => {}
                Err(e) => panic!("mock server: encrypted decode failed: {e}"),
            }
            let mut chunk = [0u8; 1024];
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Minimal server handshake used by the mock peer. Returns `None` when the
    /// client's proof was rejected (after sending `Denied`).
    fn mock_server_handshake(
        stream: &mut TcpStream,
        buf: &mut Vec<u8>,
        server_nonce: [u8; NONCE_LEN],
    ) -> Option<SessionKeys> {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let client_nonce = match read_plain::<ClientHandshake>(stream, buf)? {
            ClientHandshake::Hello { version, nonce, .. } => {
                assert_eq!(version, PROTOCOL_VERSION);
                nonce
            }
            other => panic!("expected Hello, got {other:?}"),
        };

        send_plain(
            stream,
            &ServerHandshake::Challenge {
                nonce: server_nonce,
            },
        );
        let proof = match read_plain::<ClientHandshake>(stream, buf)? {
            ClientHandshake::Auth { proof } => proof,
            other => panic!("expected Auth, got {other:?}"),
        };

        if !verify_proof(MOCK_TOKEN, &client_nonce, &server_nonce, &proof) {
            send_plain(
                stream,
                &ServerHandshake::Denied {
                    reason: "Authentication failed: the shared token does not match.".into(),
                },
            );
            return None;
        }
        send_plain(
            stream,
            &ServerHandshake::Welcome {
                server_name: "mock-ubuntu".into(),
            },
        );
        Some(derive_session_keys(
            MOCK_TOKEN,
            &client_nonce,
            &server_nonce,
        ))
    }

    fn wait_for_event(
        rx: &mut UnboundedReceiver<AppEvent>,
        timeout: Duration,
        predicate: impl Fn(&AppEvent) -> bool,
    ) -> AppEvent {
        let deadline = Instant::now() + timeout;
        loop {
            while let Ok(event) = rx.try_recv() {
                if predicate(&event) {
                    return event;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for a backend event"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn tcp_transport_runs_an_encrypted_session_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let Some(keys) = mock_server_handshake(&mut stream, &mut buf, [9; NONCE_LEN]) else {
                return Vec::new();
            };
            let mut recv = keys.server_receiver();
            let mut send = keys.server_sender();
            let mut log = Vec::new();
            while let Some(message) =
                read_encrypted::<ClientMessage>(&mut stream, &mut recv, &mut buf)
            {
                match message {
                    ClientMessage::Ping => {
                        log.push("ping".to_string());
                        // The client may hang up right as the Ping arrives; the Pong
                        // is best-effort in this mock.
                        let _ = stream.write_all(&send.seal(&ServerMessage::Pong).unwrap());
                    }
                    ClientMessage::Input(event) => log.push(format!("input:{event:?}")),
                    ClientMessage::ReleaseAll => log.push("release_all".to_string()),
                }
            }
            log
        });

        let (events_tx, mut events_rx) = unbounded::<AppEvent>();
        let transport = TcpTransport::spawn(events_tx);
        transport.connect(addr.to_string(), MOCK_TOKEN.to_string());

        match wait_for_event(&mut events_rx, Duration::from_secs(5), |event| {
            matches!(event, AppEvent::Network(NetworkEvent::Connected { .. }))
        }) {
            AppEvent::Network(NetworkEvent::Connected { server_name }) => {
                assert_eq!(server_name, "mock-ubuntu")
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let motion = InputEvent::MouseMove { dx: 7, dy: -2 };
        transport.send_input(motion);
        transport.release_all();

        // The first Stats event with a non-zero count proves the input command was
        // processed and written before the stats tick.
        wait_for_event(&mut events_rx, Duration::from_secs(5), |event| {
            matches!(
                event,
                AppEvent::Network(NetworkEvent::Stats { events_sent: 1 })
            )
        });
        // The second tick (1 s later) happens after the first 2 s heartbeat, so the
        // server is guaranteed to have a Ping queued before we disconnect.
        wait_for_event(&mut events_rx, Duration::from_secs(5), |event| {
            matches!(
                event,
                AppEvent::Network(NetworkEvent::Stats { events_sent: 1 })
            )
        });

        transport.disconnect();
        wait_for_event(&mut events_rx, Duration::from_secs(5), |event| {
            matches!(event, AppEvent::Network(NetworkEvent::Disconnected { .. }))
        });
        drop(transport);

        let log = server.join().unwrap();
        assert!(
            log.contains(&format!("input:{motion:?}")),
            "server log: {log:?}"
        );
        assert!(
            log.contains(&"release_all".to_string()),
            "server log: {log:?}"
        );
        assert!(
            log.iter().any(|entry| entry == "ping"),
            "client should have sent at least one heartbeat: {log:?}"
        );
    }

    #[test]
    fn tcp_transport_reports_authentication_failure_from_the_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            assert!(mock_server_handshake(&mut stream, &mut buf, [4; NONCE_LEN]).is_none());
        });

        let (events_tx, mut events_rx) = unbounded::<AppEvent>();
        let transport = TcpTransport::spawn(events_tx);
        transport.connect(addr.to_string(), "definitely-wrong".to_string());

        match wait_for_event(&mut events_rx, Duration::from_secs(5), |event| {
            matches!(event, AppEvent::Network(NetworkEvent::ConnectFailed { .. }))
        }) {
            AppEvent::Network(NetworkEvent::ConnectFailed { reason }) => {
                assert!(reason.contains("Authentication failed"), "reason: {reason}");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        server.join().unwrap();
    }

    #[test]
    fn mock_server_handshake_sanity_uses_the_shared_proof() {
        // Guard against the mock drifting from the protocol: a proof computed with
        // MOCK_TOKEN must verify, and one with another token must not.
        let client_nonce = [1; NONCE_LEN];
        let server_nonce = [2; NONCE_LEN];
        let proof = auth_proof(MOCK_TOKEN, &client_nonce, &server_nonce);
        assert!(verify_proof(
            MOCK_TOKEN,
            &client_nonce,
            &server_nonce,
            &proof
        ));
        assert!(!verify_proof("other", &client_nonce, &server_nonce, &proof));
    }
}
