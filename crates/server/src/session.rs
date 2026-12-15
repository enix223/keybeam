//! Application layer for the server: the protocol state machine.
//!
//! Everything here is generic over the byte stream (`AsyncRead + AsyncWrite`)
//! and the [`InputInjector`] port, so the handshake and session rules contain
//! no TCP, address, logging, or OS-specific code. That makes them portable to
//! every server platform and testable in memory with a fake injector.

use std::time::Duration;

use keybeam_protocol::{
    derive_session_keys, encode_frame, try_decode_frame, verify_proof, AeadCodec, ClientHandshake,
    ClientMessage, FrameError, ServerHandshake, ServerMessage, SessionKeys, NONCE_LEN,
    PROTOCOL_VERSION,
};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::injector::InputInjector;

/// How long the server waits for each handshake message.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long any single socket write may block.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a connected client may stay silent. Clients ping every 2 seconds,
/// so silence for this long means the link is dead and held keys are released.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(8);

/// Server-side session settings.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Name shown to clients in the handshake.
    pub server_name: String,
    /// Shared secret. Must be non-empty; the handshake and the session keys
    /// are both derived from it.
    pub token: String,
}

/// Identity and session keys of a client that completed the handshake.
#[derive(Debug)]
pub struct ClientIdentity {
    pub name: String,
    pub keys: SessionKeys,
}

/// Performs the authenticated handshake and returns the client's identity plus
/// the derived session keys.
///
/// On a protocol-level refusal the client receives `ServerHandshake::Denied`
/// before this function returns `Err`; on transport failures it returns `Err`
/// directly. `buf` carries any bytes read past a frame boundary to the next call.
pub async fn handshake(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    config: &SessionConfig,
    buf: &mut Vec<u8>,
    handshake_timeout: Duration,
) -> Result<ClientIdentity, String> {
    if config.token.is_empty() {
        // Defense in depth: main.rs always supplies or generates a token, but an
        // empty key would make the HMAC challenge trivial, so refuse outright.
        return Err("server configuration error: empty shared token".into());
    }

    let (version, client_name, client_nonce) =
        match read_frame::<ClientHandshake>(stream, buf, handshake_timeout).await? {
            Some(ClientHandshake::Hello {
                version,
                client_name,
                nonce,
            }) => (version, sanitize_name(&client_name), nonce),
            Some(ClientHandshake::Auth { .. }) => {
                let _ = send_denied(stream, "Expected a Hello message.").await;
                return Err("unexpected Auth before Hello".into());
            }
            None => return Err("client closed the connection during handshake".into()),
        };

    if version != PROTOCOL_VERSION {
        let reason = format!(
            "Protocol version mismatch: client speaks v{version}, server speaks v{PROTOCOL_VERSION}."
        );
        let _ = send_denied(stream, &reason).await;
        return Err(format!("protocol mismatch (client v{version})"));
    }

    // Fresh server nonce for every attempt, so proofs and keys never repeat.
    let mut server_nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut server_nonce);
    write_frame(
        stream,
        &ServerHandshake::Challenge {
            nonce: server_nonce,
        },
    )
    .await?;

    match read_frame::<ClientHandshake>(stream, buf, handshake_timeout).await? {
        Some(ClientHandshake::Auth { proof }) => {
            if !verify_proof(&config.token, &client_nonce, &server_nonce, &proof) {
                let _ = send_denied(
                    stream,
                    "Authentication failed: the shared token does not match.",
                )
                .await;
                return Err(format!("authentication failed for {client_name}"));
            }
        }
        Some(_) => {
            let _ = send_denied(stream, "Expected an Auth message.").await;
            return Err("unexpected handshake message".into());
        }
        None => return Err("client closed the connection during authentication".into()),
    }

    write_frame(
        stream,
        &ServerHandshake::Welcome {
            server_name: config.server_name.clone(),
        },
    )
    .await?;

    let keys = derive_session_keys(&config.token, &client_nonce, &server_nonce);
    Ok(ClientIdentity {
        name: client_name,
        keys,
    })
}

/// Streams encrypted input from an authenticated client until it disconnects,
/// times out, or sends something invalid or tampered with.
///
/// `release_all` is always invoked on the injector before returning, so a
/// disconnect can never leave a key or mouse button stuck down. Returns a
/// human-readable reason suitable for logging.
pub async fn message_loop(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    injector: &Mutex<impl InputInjector>,
    buf: &mut Vec<u8>,
    idle_timeout: Duration,
    keys: &SessionKeys,
) -> String {
    let mut receiver = keys.server_receiver();
    let mut sender = keys.server_sender();

    let reason = run_message_loop(
        stream,
        injector,
        buf,
        idle_timeout,
        &mut receiver,
        &mut sender,
    )
    .await;

    if let Err(e) = injector.lock().await.release_all() {
        eprintln!("keybeam-server: failed to release input after session: {e}");
    }
    reason
}

async fn run_message_loop(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    injector: &Mutex<impl InputInjector>,
    buf: &mut Vec<u8>,
    idle_timeout: Duration,
    receiver: &mut AeadCodec,
    sender: &mut AeadCodec,
) -> String {
    loop {
        let message =
            match read_encrypted::<ClientMessage>(stream, receiver, buf, idle_timeout).await {
                Ok(Some(message)) => message,
                Ok(None) => return "client closed the connection".into(),
                Err(reason) => return reason,
            };

        match message {
            ClientMessage::Input(event) => {
                if let Err(e) = injector.lock().await.apply(event) {
                    return format!("injection failed: {e}");
                }
            }
            ClientMessage::ReleaseAll => {
                if let Err(e) = injector.lock().await.release_all() {
                    eprintln!("keybeam-server: ReleaseAll failed: {e}");
                }
            }
            ClientMessage::Ping => {
                if let Err(reason) = write_encrypted(stream, sender, &ServerMessage::Pong).await {
                    return reason;
                }
            }
        }
    }
}

/// Politely refuses a second controller while another session is active.
/// Reads and discards the client's Hello so the Denied reply arrives when the
/// client expects a handshake response. Best effort: errors are ignored by the caller.
pub async fn reject_busy(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    buf: &mut Vec<u8>,
    handshake_timeout: Duration,
) -> Result<(), String> {
    let _ = read_frame::<ClientHandshake>(stream, buf, handshake_timeout).await;
    send_denied(
        stream,
        "Another controller is already connected to this server. Close it and try again.",
    )
    .await
}

async fn send_denied(stream: &mut (impl AsyncWrite + Unpin), reason: &str) -> Result<(), String> {
    write_frame(
        stream,
        &ServerHandshake::Denied {
            reason: reason.to_string(),
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// Plaintext framing (handshake only)
// ---------------------------------------------------------------------------

/// Reads until one complete plaintext frame is available. `Ok(None)` is a clean
/// EOF at a frame boundary.
async fn read_frame<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    buf: &mut Vec<u8>,
    wait: Duration,
) -> Result<Option<T>, String> {
    loop {
        match try_decode_frame::<T>(buf) {
            Ok(Some(value)) => return Ok(Some(value)),
            Ok(None) => {}
            Err(e) => return Err(format!("protocol error: {e}")),
        }

        if !fill_buffer(stream, buf, wait).await? {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err("client closed the connection in the middle of a frame".into())
            };
        }
    }
}

async fn write_frame<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    message: &T,
) -> Result<(), String> {
    let frame = encode_frame(message).map_err(|e| format!("encode error: {e}"))?;
    write_all_timed(stream, &frame).await
}

// ---------------------------------------------------------------------------
// Encrypted framing (established session)
// ---------------------------------------------------------------------------

async fn read_encrypted<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    codec: &mut AeadCodec,
    buf: &mut Vec<u8>,
    wait: Duration,
) -> Result<Option<T>, String> {
    loop {
        match codec.open::<T>(buf) {
            Ok(Some(value)) => return Ok(Some(value)),
            Ok(None) => {}
            Err(FrameError::Crypto(e)) => return Err(format!("session security error: {e}")),
            Err(e) => return Err(format!("protocol error: {e}")),
        }

        if !fill_buffer(stream, buf, wait).await? {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err("client closed the connection in the middle of a frame".into())
            };
        }
    }
}

async fn write_encrypted<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    codec: &mut AeadCodec,
    message: &T,
) -> Result<(), String> {
    let frame = codec
        .seal(message)
        .map_err(|e| format!("encode error: {e}"))?;
    write_all_timed(stream, &frame).await
}

/// Reads more bytes into `buf`. Returns `Ok(false)` on EOF. Each read call is
/// bounded by `wait`.
async fn fill_buffer(
    stream: &mut (impl AsyncRead + Unpin),
    buf: &mut Vec<u8>,
    wait: Duration,
) -> Result<bool, String> {
    let mut chunk = [0u8; 1024];
    let read = match timeout(wait, stream.read(&mut chunk)).await {
        Err(_) => return Err("timed out waiting for the client".into()),
        Ok(Err(e)) => return Err(format!("read error: {e}")),
        Ok(Ok(read)) => read,
    };
    if read == 0 {
        return Ok(false);
    }
    buf.extend_from_slice(&chunk[..read]);
    Ok(true)
}

async fn write_all_timed(
    stream: &mut (impl AsyncWrite + Unpin),
    frame: &[u8],
) -> Result<(), String> {
    match timeout(WRITE_TIMEOUT, stream.write_all(frame)).await {
        Err(_) => Err("timed out writing to the client".into()),
        Ok(Err(e)) => Err(format!("write error: {e}")),
        Ok(Ok(())) => Ok(()),
    }
}

/// Strips control characters, trims, and bounds the length before a
/// client-supplied name is used in logs.
fn sanitize_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(48)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "keybeam-client".into()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use keybeam_protocol::{
        auth_proof, derive_session_keys, encode_frame, try_decode_frame, AeadCodec, InputEvent,
        KeyCode, MouseButton, SessionKeys, NONCE_LEN,
    };
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    const TOKEN: &str = "s3cret";
    const SHORT: Duration = Duration::from_millis(400);

    #[derive(Clone, Default)]
    struct FakeInjector {
        log: Arc<StdMutex<Vec<String>>>,
    }

    impl InputInjector for FakeInjector {
        fn apply(&mut self, event: InputEvent) -> std::io::Result<()> {
            self.log.lock().unwrap().push(format!("apply:{event:?}"));
            Ok(())
        }
        fn release_all(&mut self) -> std::io::Result<()> {
            self.log.lock().unwrap().push("release_all".into());
            Ok(())
        }
    }

    fn config() -> SessionConfig {
        SessionConfig {
            server_name: "ubuntu".into(),
            token: TOKEN.into(),
        }
    }

    async fn send_plain<T: Serialize>(stream: &mut DuplexStream, value: &T) {
        stream
            .write_all(&encode_frame(value).unwrap())
            .await
            .unwrap();
    }

    async fn recv_plain<T: DeserializeOwned>(
        stream: &mut DuplexStream,
        buf: &mut Vec<u8>,
    ) -> Option<T> {
        loop {
            if let Some(value) = try_decode_frame::<T>(buf).unwrap() {
                return Some(value);
            }
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..read]);
        }
    }

    async fn send_encrypted<T: Serialize>(
        stream: &mut DuplexStream,
        codec: &mut AeadCodec,
        value: &T,
    ) {
        stream.write_all(&codec.seal(value).unwrap()).await.unwrap();
    }

    async fn recv_encrypted<T: DeserializeOwned>(
        stream: &mut DuplexStream,
        codec: &mut AeadCodec,
        buf: &mut Vec<u8>,
    ) -> Option<T> {
        loop {
            if let Some(value) = codec.open::<T>(buf).unwrap() {
                return Some(value);
            }
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..read]);
        }
    }

    /// Runs the client half of the handshake concurrently with the server half.
    /// Returns the client stream positioned after Welcome, the leftover client
    /// read buffer, the identity + keys produced by the server, and the client's
    /// independently derived keys.
    async fn establish(
        client_name: &str,
    ) -> (
        DuplexStream,
        DuplexStream,
        ClientIdentity,
        SessionKeys,
        Vec<u8>,
    ) {
        let (mut client, mut server) = duplex(8192);
        let client_name = client_name.to_string();

        let client_task = tokio::spawn(async move {
            let mut cbuf = Vec::new();
            let client_nonce = [7u8; NONCE_LEN];
            send_plain(
                &mut client,
                &ClientHandshake::Hello {
                    version: PROTOCOL_VERSION,
                    client_name,
                    nonce: client_nonce,
                },
            )
            .await;
            let server_nonce = match recv_plain::<ServerHandshake>(&mut client, &mut cbuf)
                .await
                .unwrap()
            {
                ServerHandshake::Challenge { nonce } => nonce,
                other => panic!("expected Challenge, got {other:?}"),
            };
            send_plain(
                &mut client,
                &ClientHandshake::Auth {
                    proof: auth_proof(TOKEN, &client_nonce, &server_nonce),
                },
            )
            .await;
            match recv_plain::<ServerHandshake>(&mut client, &mut cbuf)
                .await
                .unwrap()
            {
                ServerHandshake::Welcome { server_name } => assert_eq!(server_name, "ubuntu"),
                other => panic!("expected Welcome, got {other:?}"),
            }
            let keys = derive_session_keys(TOKEN, &client_nonce, &server_nonce);
            (client, cbuf, keys)
        });

        let mut sbuf = Vec::new();
        let identity = handshake(&mut server, &config(), &mut sbuf, SHORT)
            .await
            .unwrap();
        let (client, _cbuf, client_keys) = client_task.await.unwrap();
        (client, server, identity, client_keys, sbuf)
    }

    #[tokio::test]
    async fn handshake_rejects_a_wrong_proof_and_sends_denied() {
        let (mut client, mut server) = duplex(4096);
        let client_nonce = [7u8; NONCE_LEN];

        let client_task = tokio::spawn(async move {
            let mut cbuf = Vec::new();
            send_plain(
                &mut client,
                &ClientHandshake::Hello {
                    version: PROTOCOL_VERSION,
                    client_name: "mallory".into(),
                    nonce: client_nonce,
                },
            )
            .await;
            let server_nonce = match recv_plain::<ServerHandshake>(&mut client, &mut cbuf)
                .await
                .unwrap()
            {
                ServerHandshake::Challenge { nonce } => nonce,
                other => panic!("expected Challenge, got {other:?}"),
            };
            send_plain(
                &mut client,
                &ClientHandshake::Auth {
                    proof: auth_proof("wrong", &client_nonce, &server_nonce),
                },
            )
            .await;
            recv_plain::<ServerHandshake>(&mut client, &mut cbuf)
                .await
                .unwrap()
        });

        let mut sbuf = Vec::new();
        let err = handshake(&mut server, &config(), &mut sbuf, SHORT)
            .await
            .unwrap_err();
        assert!(err.contains("authentication failed"), "unexpected: {err}");

        let reply = client_task.await.unwrap();
        match reply {
            ServerHandshake::Denied { reason } => assert!(reason.contains("Authentication failed")),
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn handshake_accepts_the_right_token_and_both_sides_agree_on_keys() {
        let (mut client, mut server, identity, client_keys, _sbuf) =
            establish("alice\x1b[31m\n").await;
        assert_eq!(identity.name, "alice[31m");

        // Server -> client direction: the server's sender must open with the client's receiver.
        let mut server_send = identity.keys.server_sender();
        let mut client_recv = client_keys.client_receiver();
        send_encrypted(&mut server, &mut server_send, &ServerMessage::Pong).await;
        let mut cbuf = Vec::new();
        let pong: ServerMessage = recv_encrypted(&mut client, &mut client_recv, &mut cbuf)
            .await
            .unwrap();
        assert_eq!(pong, ServerMessage::Pong);

        // Client -> server direction: the client's sender must open with the server's receiver.
        let mut client_send = client_keys.client_sender();
        let mut server_recv = identity.keys.server_receiver();
        send_encrypted(&mut client, &mut client_send, &ClientMessage::Ping).await;
        let mut sbuf = Vec::new();
        let ping: ClientMessage = recv_encrypted(&mut server, &mut server_recv, &mut sbuf)
            .await
            .unwrap();
        assert_eq!(ping, ClientMessage::Ping);
    }

    #[tokio::test]
    async fn handshake_denies_version_mismatch() {
        let (mut client, mut server) = duplex(4096);
        let mut cbuf = Vec::new();
        let mut sbuf = Vec::new();

        send_plain(
            &mut client,
            &ClientHandshake::Hello {
                version: PROTOCOL_VERSION + 1,
                client_name: "future".into(),
                nonce: [0; NONCE_LEN],
            },
        )
        .await;

        let err = handshake(&mut server, &config(), &mut sbuf, SHORT)
            .await
            .unwrap_err();
        assert!(err.contains("protocol mismatch"), "unexpected: {err}");

        let denied: ServerHandshake = recv_plain(&mut client, &mut cbuf).await.unwrap();
        assert!(matches!(denied, ServerHandshake::Denied { .. }));
    }

    #[tokio::test]
    async fn session_applies_input_answers_pings_and_releases_on_close() {
        let (mut client, server, identity, client_keys, sbuf) = establish("bob").await;
        let server_keys = identity.keys;
        let mut c_send = client_keys.client_sender();
        let mut c_recv = client_keys.client_receiver();
        let mut cbuf = Vec::new();

        let fake = FakeInjector::default();
        let log = Arc::clone(&fake.log);
        let injector = Arc::new(Mutex::new(fake));

        let server_task = tokio::spawn(async move {
            let mut sbuf = sbuf;
            message_loop(
                &mut { server },
                &injector,
                &mut sbuf,
                Duration::from_secs(5),
                &server_keys,
            )
            .await
        });

        send_encrypted(
            &mut client,
            &mut c_send,
            &ClientMessage::Input(InputEvent::Key {
                key: KeyCode::A,
                pressed: true,
            }),
        )
        .await;
        send_encrypted(
            &mut client,
            &mut c_send,
            &ClientMessage::Input(InputEvent::MouseMove { dx: 5, dy: -3 }),
        )
        .await;
        send_encrypted(&mut client, &mut c_send, &ClientMessage::Ping).await;
        let pong: ServerMessage = recv_encrypted(&mut client, &mut c_recv, &mut cbuf)
            .await
            .unwrap();
        assert_eq!(pong, ServerMessage::Pong);

        send_encrypted(&mut client, &mut c_send, &ClientMessage::ReleaseAll).await;
        drop(client);

        let reason = server_task.await.unwrap();
        assert_eq!(reason, "client closed the connection");

        assert_eq!(
            log.lock().unwrap().clone(),
            vec![
                "apply:Key { key: A, pressed: true }".to_string(),
                "apply:MouseMove { dx: 5, dy: -3 }".to_string(),
                "release_all".to_string(), // explicit ReleaseAll frame
                "release_all".to_string(), // guaranteed cleanup on disconnect
            ]
        );
    }

    #[tokio::test]
    async fn silent_client_times_out_and_release_all_runs() {
        let (mut client, mut server, identity, client_keys, sbuf) = establish("quiet").await;
        let mut c_send = client_keys.client_sender();

        let fake = FakeInjector::default();
        let log = Arc::clone(&fake.log);
        let injector = Arc::new(Mutex::new(fake));
        let server_keys = identity.keys;

        let server_task = tokio::spawn(async move {
            let mut sbuf = sbuf;
            message_loop(
                &mut server,
                &injector,
                &mut sbuf,
                Duration::from_millis(150),
                &server_keys,
            )
            .await
        });

        // Hold a modifier and a mouse button, then go silent while keeping the socket open.
        send_encrypted(
            &mut client,
            &mut c_send,
            &ClientMessage::Input(InputEvent::Key {
                key: KeyCode::ShiftLeft,
                pressed: true,
            }),
        )
        .await;
        send_encrypted(
            &mut client,
            &mut c_send,
            &ClientMessage::Input(InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            }),
        )
        .await;

        let reason = server_task.await.unwrap();
        assert!(reason.contains("timed out"), "unexpected reason: {reason}");
        assert_eq!(
            log.lock().unwrap().last().unwrap(),
            "release_all",
            "held keys and buttons must be released when the client goes silent"
        );
        drop(client);
    }

    #[tokio::test]
    async fn tampered_frame_ends_session_and_releases() {
        let (mut client, mut server, identity, client_keys, sbuf) = establish("tamper").await;
        let mut c_send = client_keys.client_sender();

        let fake = FakeInjector::default();
        let log = Arc::clone(&fake.log);
        let injector = Arc::new(Mutex::new(fake));
        let server_keys = identity.keys;

        let server_task = tokio::spawn(async move {
            let mut sbuf = sbuf;
            message_loop(
                &mut server,
                &injector,
                &mut sbuf,
                Duration::from_secs(5),
                &server_keys,
            )
            .await
        });

        send_encrypted(
            &mut client,
            &mut c_send,
            &ClientMessage::Input(InputEvent::Key {
                key: KeyCode::A,
                pressed: true,
            }),
        )
        .await;

        // Flip one bit in the ciphertext of the next frame.
        let mut frame = c_send.seal(&ClientMessage::Ping).unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        client.write_all(&frame).await.unwrap();

        let reason = server_task.await.unwrap();
        assert!(
            reason.contains("security error"),
            "unexpected reason: {reason}"
        );
        assert_eq!(
            log.lock().unwrap().clone(),
            vec![
                "apply:Key { key: A, pressed: true }".to_string(),
                "release_all".to_string(),
            ]
        );
        drop(client);
    }

    #[tokio::test]
    async fn replayed_frame_ends_session() {
        let (mut client, mut server, identity, client_keys, sbuf) = establish("replay").await;
        let mut c_send = client_keys.client_sender();

        let fake = FakeInjector::default();
        let log = Arc::clone(&fake.log);
        let injector = Arc::new(Mutex::new(fake));
        let server_keys = identity.keys;

        let server_task = tokio::spawn(async move {
            let mut sbuf = sbuf;
            message_loop(
                &mut server,
                &injector,
                &mut sbuf,
                Duration::from_secs(5),
                &server_keys,
            )
            .await
        });

        let ping = c_send.seal(&ClientMessage::Ping).unwrap();
        client.write_all(&ping).await.unwrap();
        client.write_all(&ping).await.unwrap();

        let reason = server_task.await.unwrap();
        assert!(
            reason.contains("security error"),
            "unexpected reason: {reason}"
        );
        assert_eq!(
            log.lock().unwrap().last().map(String::as_str),
            Some("release_all")
        );
        drop(client);
    }

    #[tokio::test]
    async fn busy_rejection_sends_denied_after_hello() {
        let (mut client, mut server) = duplex(4096);
        let mut cbuf = Vec::new();

        send_plain(
            &mut client,
            &ClientHandshake::Hello {
                version: PROTOCOL_VERSION,
                client_name: "second".into(),
                nonce: [6; NONCE_LEN],
            },
        )
        .await;

        let server_task = tokio::spawn(async move {
            let mut sbuf = Vec::new();
            reject_busy(&mut server, &mut sbuf, SHORT).await
        });

        let reply: ServerHandshake = recv_plain(&mut client, &mut cbuf).await.unwrap();
        match reply {
            ServerHandshake::Denied { reason } => assert!(reason.contains("already connected")),
            other => panic!("expected Denied, got {other:?}"),
        }
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn sanitize_name_strips_control_characters_and_bounds_length() {
        assert_eq!(sanitize_name("bob\x1b[2J\x07"), "bob[2J");
        assert_eq!(sanitize_name("   \n"), "keybeam-client");
        assert_eq!(sanitize_name(""), "keybeam-client");
        assert_eq!(sanitize_name(&"x".repeat(100)).len(), 48);
    }
}
