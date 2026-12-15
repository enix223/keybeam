//! Infrastructure layer: TCP listener and connection lifecycle.
//!
//! This module owns sockets, the one-controller-at-a-time policy, status
//! publishing, and logging. It delegates all protocol rules to
//! [`crate::session`] and all input effects to the [`InputInjector`] port, so it
//! is portable across server platforms.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Mutex;

use crate::injector::InputInjector;
use crate::session::{self, SessionConfig, HANDSHAKE_TIMEOUT, IDLE_TIMEOUT};
use crate::status::{ServerControl, StatusHandle};

/// Accepts clients and control requests forever.
///
/// Only one session may control the machine at a time; additional connections
/// receive a "busy" denial during the handshake. Control requests from the
/// presentation layer (for example the tray's "Release all held keys") are
/// handled between accepts and share the injector with the active session.
pub async fn accept_loop<I>(
    listener: TcpListener,
    injector: Arc<Mutex<I>>,
    config: SessionConfig,
    status: StatusHandle,
    mut control_rx: UnboundedReceiver<ServerControl>,
) where
    I: InputInjector + 'static,
{
    let busy = Arc::new(AtomicBool::new(false));

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("keybeam-server: accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);

                if busy.swap(true, Ordering::AcqRel) {
                    tokio::spawn(reject_busy(stream, peer));
                    continue;
                }

                let injector = Arc::clone(&injector);
                let busy_flag = Arc::clone(&busy);
                let config = config.clone();
                let status = status.clone();
                tokio::spawn(async move {
                    serve_connection(stream, peer, injector, config, busy_flag, status).await;
                });
            }
            Some(command) = control_rx.recv() => {
                match command {
                    ServerControl::ReleaseAll => {
                        match injector.lock().await.release_all() {
                            Ok(()) => println!("released all held keys and buttons (requested from tray)"),
                            Err(e) => eprintln!("release-all failed: {e}"),
                        }
                    }
                }
            }
        }
    }
}

async fn serve_connection<I>(
    mut stream: TcpStream,
    peer: SocketAddr,
    injector: Arc<Mutex<I>>,
    config: SessionConfig,
    busy: Arc<AtomicBool>,
    status: StatusHandle,
) where
    I: InputInjector + 'static,
{
    let mut buf = Vec::new();
    let peer_text = peer.to_string();
    let mut clear_status_for: Option<String> = None;

    match session::handshake(&mut stream, &config, &mut buf, HANDSHAKE_TIMEOUT).await {
        Ok(identity) => {
            status.set_connected(identity.name.clone(), peer_text.clone());
            clear_status_for = Some(peer_text);
            println!("[{peer}] connected: {}", identity.name);
            let end_reason = session::message_loop(
                &mut stream,
                &injector,
                &mut buf,
                IDLE_TIMEOUT,
                &identity.keys,
            )
            .await;
            // Belt and braces: message_loop already releases everything on exit.
            if let Err(e) = injector.lock().await.release_all() {
                eprintln!("[{peer}] release-all failed: {e}");
            }
            println!("[{peer}] disconnected: {end_reason}");
        }
        Err(reason) => {
            println!("[{peer}] connection rejected: {reason}");
            // Nothing should be held during a handshake, but resetting is cheap.
            if let Err(e) = injector.lock().await.release_all() {
                eprintln!("[{peer}] release-all failed: {e}");
            }
        }
    }

    // Release the slot before clearing the status, so any controller that sees an
    // idle status can immediately connect. `clear_connection` ignores the update
    // if a newer session already published its own status.
    busy.store(false, Ordering::Release);
    if let Some(peer_text) = clear_status_for {
        status.clear_connection(&peer_text);
    }
}

async fn reject_busy(mut stream: TcpStream, peer: SocketAddr) {
    let mut buf = Vec::new();
    match session::reject_busy(&mut stream, &mut buf, HANDSHAKE_TIMEOUT).await {
        Ok(()) => println!("[{peer}] rejected: server busy (another controller is connected)"),
        Err(reason) => {
            println!("[{peer}] rejected: server busy (could not notify client: {reason})")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use keybeam_protocol::{
        auth_proof, derive_session_keys, encode_frame, try_decode_frame, AeadCodec,
        ClientHandshake, ClientMessage, InputEvent, KeyCode, ServerHandshake, ServerMessage,
        SessionKeys, NONCE_LEN, PROTOCOL_VERSION,
    };
    use serde::de::DeserializeOwned;
    use serde::Serialize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::status::ConnectionInfo;

    const TOKEN: &str = "listener-test-token";

    #[derive(Clone, Default)]
    struct FakeInjector {
        log: Arc<StdMutex<Vec<String>>>,
    }

    impl InputInjector for FakeInjector {
        fn apply(&mut self, event: InputEvent) -> std::io::Result<()> {
            self.log.lock().unwrap().push(format!("{event:?}"));
            Ok(())
        }
        fn release_all(&mut self) -> std::io::Result<()> {
            self.log.lock().unwrap().push("release_all".into());
            Ok(())
        }
    }

    async fn send_plain(stream: &mut TcpStream, message: &impl Serialize) {
        stream
            .write_all(&encode_frame(message).unwrap())
            .await
            .unwrap();
    }

    async fn recv_plain<T: DeserializeOwned>(stream: &mut TcpStream, buf: &mut Vec<u8>) -> T {
        loop {
            if let Some(value) = try_decode_frame::<T>(buf).unwrap() {
                return value;
            }
            let mut chunk = [0u8; 1024];
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
                .await
                .expect("timed out reading from server")
                .unwrap();
            assert!(n > 0, "server closed the connection");
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn send_encrypted(
        stream: &mut TcpStream,
        codec: &mut AeadCodec,
        message: &impl Serialize,
    ) {
        stream
            .write_all(&codec.seal(message).unwrap())
            .await
            .unwrap();
    }

    async fn recv_encrypted<T: DeserializeOwned>(
        stream: &mut TcpStream,
        codec: &mut AeadCodec,
        buf: &mut Vec<u8>,
    ) -> T {
        loop {
            if let Some(value) = codec.open::<T>(buf).unwrap() {
                return value;
            }
            let mut chunk = [0u8; 1024];
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
                .await
                .expect("timed out reading from server")
                .unwrap();
            assert!(n > 0, "server closed the connection");
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn client_connect(addr: SocketAddr, name: &str) -> (TcpStream, SessionKeys, Vec<u8>) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();
        let client_nonce = [5u8; NONCE_LEN];
        send_plain(
            &mut stream,
            &ClientHandshake::Hello {
                version: PROTOCOL_VERSION,
                client_name: name.into(),
                nonce: client_nonce,
            },
        )
        .await;
        let server_nonce = match recv_plain::<ServerHandshake>(&mut stream, &mut buf).await {
            ServerHandshake::Challenge { nonce } => nonce,
            other => panic!("expected Challenge, got {other:?}"),
        };
        send_plain(
            &mut stream,
            &ClientHandshake::Auth {
                proof: auth_proof(TOKEN, &client_nonce, &server_nonce),
            },
        )
        .await;
        match recv_plain::<ServerHandshake>(&mut stream, &mut buf).await {
            ServerHandshake::Welcome { server_name } => assert_eq!(server_name, "test-server"),
            other => panic!("expected Welcome, got {other:?}"),
        }
        (
            stream,
            derive_session_keys(TOKEN, &client_nonce, &server_nonce),
            buf,
        )
    }

    async fn wait_until(mut condition: impl FnMut() -> bool, what: &str) {
        for _ in 0..300 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[tokio::test]
    async fn listener_serves_one_controller_enforces_busy_and_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status = StatusHandle::new("test-server", addr.to_string());
        let config = SessionConfig {
            server_name: "test-server".into(),
            token: TOKEN.into(),
        };

        let fake = FakeInjector::default();
        let log = Arc::clone(&fake.log);
        let injector = Arc::new(Mutex::new(fake));
        let (control_tx, control_rx) = tokio::sync::mpsc::unbounded_channel();

        let server_task = tokio::spawn(accept_loop(
            listener,
            Arc::clone(&injector),
            config,
            status.clone(),
            control_rx,
        ));

        // 1. First controller connects, sends input, and gets a Pong: the session
        //    is fully established and status has been published.
        let (mut client1, keys1, mut buf1) = client_connect(addr, "alice").await;
        let mut send1 = keys1.client_sender();
        let mut recv1 = keys1.client_receiver();
        let press = InputEvent::Key {
            key: KeyCode::A,
            pressed: true,
        };
        send_encrypted(&mut client1, &mut send1, &ClientMessage::Input(press)).await;
        send_encrypted(&mut client1, &mut send1, &ClientMessage::Ping).await;
        assert!(matches!(
            recv_encrypted::<ServerMessage>(&mut client1, &mut recv1, &mut buf1).await,
            ServerMessage::Pong
        ));
        assert!(
            matches!(status.snapshot().connection, ConnectionInfo::Active { ref name, .. } if name == "alice"),
            "status should name the connected controller: {:?}",
            status.snapshot()
        );

        // 2. A second controller is refused as busy without disturbing the first.
        let mut client2 = TcpStream::connect(addr).await.unwrap();
        let mut buf2 = Vec::new();
        send_plain(
            &mut client2,
            &ClientHandshake::Hello {
                version: PROTOCOL_VERSION,
                client_name: "bob".into(),
                nonce: [6; NONCE_LEN],
            },
        )
        .await;
        match recv_plain::<ServerHandshake>(&mut client2, &mut buf2).await {
            ServerHandshake::Denied { reason } => assert!(reason.contains("already connected")),
            other => panic!("expected Denied, got {other:?}"),
        }
        drop(client2);

        // 3. A tray-style ReleaseAll is handled between accepts and leaves the
        //    first session intact.
        control_tx.send(ServerControl::ReleaseAll).unwrap();
        let log_handle = Arc::clone(&log);
        wait_until(
            || {
                log_handle
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|entry| entry == "release_all")
            },
            "control-channel release_all",
        )
        .await;
        send_encrypted(&mut client1, &mut send1, &ClientMessage::Ping).await;
        assert!(matches!(
            recv_encrypted::<ServerMessage>(&mut client1, &mut recv1, &mut buf1).await,
            ServerMessage::Pong
        ));

        // 4. Disconnecting publishes idle status and frees the single-controller
        //    slot for the next client.
        drop(client1);
        let status_handle = status.clone();
        wait_until(
            || matches!(status_handle.snapshot().connection, ConnectionInfo::None),
            "status to become idle",
        )
        .await;

        let (mut client3, keys3, mut buf3) = client_connect(addr, "carol").await;
        let mut send3 = keys3.client_sender();
        let mut recv3 = keys3.client_receiver();
        send_encrypted(&mut client3, &mut send3, &ClientMessage::Ping).await;
        assert!(matches!(
            recv_encrypted::<ServerMessage>(&mut client3, &mut recv3, &mut buf3).await,
            ServerMessage::Pong
        ));
        let status_handle = status.clone();
        wait_until(
            || matches!(status_handle.snapshot().connection, ConnectionInfo::Active { ref name, .. } if name == "carol"),
            "status to name carol",
        )
        .await;
        drop(client3);
        let status_handle = status.clone();
        wait_until(
            || matches!(status_handle.snapshot().connection, ConnectionInfo::None),
            "status to become idle again",
        )
        .await;

        let entries = log.lock().unwrap().clone();
        assert!(entries.contains(&format!("{press:?}")), "log: {entries:?}");
        assert!(entries.iter().any(|entry| entry == "release_all"));

        server_task.abort();
    }
}
