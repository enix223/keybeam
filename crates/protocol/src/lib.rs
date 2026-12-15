//! Wire protocol shared by `keybeam-client` and `keybeam-server`.
//!
//! Transport: a plain TCP stream on the LAN. Every message is one *frame*:
//! a 4-byte big-endian payload length followed by a payload.
//!
//! Handshake (client = the machine that captures input, server = the machine
//! being controlled). A shared token is always required:
//!
//! ```text
//! client -> server  ClientHandshake::Hello { version, client_name, nonce }   (plaintext)
//! server -> client  ServerHandshake::Challenge { nonce }                     (plaintext)
//! client -> server  ClientHandshake::Auth { proof }                          (plaintext)
//! server -> client  ServerHandshake::Welcome { server_name }   (or Denied { reason })
//! ```
//!
//! `proof = HMAC-SHA256(token, "keybeam-auth-v1" || client_nonce || server_nonce)`.
//! Both sides then derive per-session, per-direction ChaCha20-Poly1305 keys from
//! the token and both nonces (see [`derive_session_keys`]). Every frame after
//! `Welcome` is encrypted and authenticated with those keys ([`AeadCodec`]),
//! using an implicit per-direction frame counter as the nonce, which also
//! rejects replayed, reordered, or tampered frames.
//!
//! After `Welcome`, the client streams [`ClientMessage`] values and the server
//! answers every `Ping` with a `ServerMessage::Pong`.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Protocol version negotiated in the handshake. Bump on any wire-incompatible change.
pub const PROTOCOL_VERSION: u16 = 1;
/// Default TCP port used by the server.
pub const DEFAULT_PORT: u16 = 47_777;
/// Largest accepted plaintext payload of a frame. Real messages are a few dozen bytes.
pub const MAX_FRAME_LEN: usize = 64 * 1024;
/// Length of the handshake nonces.
pub const NONCE_LEN: usize = 16;
/// Length of an authentication proof (HMAC-SHA256 output).
pub const PROOF_LEN: usize = 32;
/// Length of a session key (256-bit ChaCha20-Poly1305 key).
pub const KEY_LEN: usize = 32;
/// Size of the Poly1305 authentication tag appended to every encrypted frame.
pub const AEAD_TAG_LEN: usize = 16;
/// Largest accepted encrypted frame payload (ciphertext including the tag).
pub const MAX_ENCRYPTED_FRAME_LEN: usize = MAX_FRAME_LEN + AEAD_TAG_LEN;

const AEAD_NONCE_LEN: usize = 12;
const AAD_CLIENT_TO_SERVER: &[u8] = b"keybeam-c2s-v1";
const AAD_SERVER_TO_CLIENT: &[u8] = b"keybeam-s2c-v1";
const KDF_LABEL_CLIENT_TO_SERVER: &[u8] = b"keybeam-key-c2s-v1";
const KDF_LABEL_SERVER_TO_CLIENT: &[u8] = b"keybeam-key-s2c-v1";
const AUTH_LABEL: &[u8] = b"keybeam-auth-v1";

macro_rules! key_codes {
    ($($variant:ident),* $(,)?) => {
        /// A physical key, independent of keyboard layout.
        ///
        /// These are logical positions (like USB HID usages / DOM `KeyboardEvent.code`),
        /// not characters: `A` is the key labelled A on a US keyboard regardless of Shift
        /// or Caps Lock. The client maps macOS virtual keycodes to this enum and the
        /// server maps it to Linux evdev keycodes.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum KeyCode {
            $($variant,)*
        }

        impl KeyCode {
            /// Every key this protocol understands. Useful for enumerating device capabilities.
            pub const ALL: &'static [KeyCode] = &[$(KeyCode::$variant),*];
        }
    };
}

key_codes! {
    A, B, C, D, E, F, G, H, I, J, K, L, M,
    N, O, P, Q, R, S, T, U, V, W, X, Y, Z,

    Digit0, Digit1, Digit2, Digit3, Digit4, Digit5, Digit6, Digit7, Digit8, Digit9,

    F1, F2, F3, F4, F5, F6, F7, F8, F9, F10,
    F11, F12, F13, F14, F15, F16, F17, F18, F19, F20,

    Escape, Enter, Tab, Space, Backspace, Delete, Insert,
    Home, End, PageUp, PageDown,
    ArrowUp, ArrowDown, ArrowLeft, ArrowRight,

    Minus, Equal, BracketLeft, BracketRight, Backslash,
    Semicolon, Quote, Backquote, Comma, Period, Slash, IntlBackslash,

    ControlLeft, ControlRight, ShiftLeft, ShiftRight,
    AltLeft, AltRight, MetaLeft, MetaRight,
    CapsLock, NumLock, ScrollLock, PrintScreen, Pause, Menu,

    Numpad0, Numpad1, Numpad2, Numpad3, Numpad4,
    Numpad5, Numpad6, Numpad7, Numpad8, Numpad9,
    NumpadAdd, NumpadSubtract, NumpadMultiply, NumpadDivide,
    NumpadDecimal, NumpadEnter, NumpadEqual, NumpadClear,
}

/// Mouse buttons understood by the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    /// The "back" side button (X1).
    Back,
    /// The "forward" side button (X2).
    Forward,
}

/// A single low-level input action. Mouse movement is relative (deltas), scrolling is
/// expressed in wheel "steps" (one notch = 1, positive = up / right).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputEvent {
    Key { key: KeyCode, pressed: bool },
    MouseMove { dx: i32, dy: i32 },
    MouseButton { button: MouseButton, pressed: bool },
    Scroll { dx: i32, dy: i32 },
}

/// First phase of the handshake: client -> server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientHandshake {
    Hello {
        version: u16,
        client_name: String,
        /// Random nonce chosen by the client, echoed back through the HMAC proof.
        nonce: [u8; NONCE_LEN],
    },
    Auth {
        proof: [u8; PROOF_LEN],
    },
}

/// First phase of the handshake: server -> client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerHandshake {
    Challenge { nonce: [u8; NONCE_LEN] },
    Welcome { server_name: String },
    Denied { reason: String },
}

/// Messages sent by the client after a successful handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientMessage {
    Input(InputEvent),
    /// Release every key and mouse button the server currently believes is held.
    ReleaseAll,
    /// Liveness ping; the server replies with [`ServerMessage::Pong`].
    Ping,
}

/// Messages sent by the server after a successful handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerMessage {
    Pong,
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Computes the authentication proof for a shared token and the two handshake nonces.
///
/// `proof = HMAC-SHA256(key = token, msg = "keybeam-auth-v1" || client_nonce || server_nonce)`
pub fn auth_proof(
    token: &str,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> [u8; PROOF_LEN] {
    hmac_sha256(token.as_bytes(), &[AUTH_LABEL, client_nonce, server_nonce])
}

/// Constant-time verification of a client's [`ClientHandshake::Auth`] proof.
pub fn verify_proof(
    token: &str,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    proof: &[u8; PROOF_LEN],
) -> bool {
    let expected = auth_proof(token, client_nonce, server_nonce);
    constant_time_eq(&expected, proof)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Per-session traffic keys, one per direction. Derived from the shared token
/// and both handshake nonces; each side must use the matching accessor.
pub struct SessionKeys {
    client_to_server: [u8; KEY_LEN],
    server_to_client: [u8; KEY_LEN],
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material, even accidentally through a Debug log.
        f.write_str("SessionKeys(<redacted>)")
    }
}

/// Derives the encrypted-session keys for the given token and handshake nonces.
///
/// The two directions use distinct keys and distinct associated data, so a frame
/// encrypted for one direction can never be accepted in the other.
pub fn derive_session_keys(
    token: &str,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> SessionKeys {
    SessionKeys {
        client_to_server: hmac_sha256(
            token.as_bytes(),
            &[KDF_LABEL_CLIENT_TO_SERVER, client_nonce, server_nonce],
        ),
        server_to_client: hmac_sha256(
            token.as_bytes(),
            &[KDF_LABEL_SERVER_TO_CLIENT, client_nonce, server_nonce],
        ),
    }
}

impl SessionKeys {
    /// Encrypts/performs the client -> server direction.
    pub fn client_sender(&self) -> AeadCodec {
        AeadCodec::new(&self.client_to_server, AAD_CLIENT_TO_SERVER)
    }

    /// Decrypts what the server sends to the client.
    pub fn client_receiver(&self) -> AeadCodec {
        AeadCodec::new(&self.server_to_client, AAD_SERVER_TO_CLIENT)
    }

    /// Encrypts/authenticates what the server sends to the client.
    pub fn server_sender(&self) -> AeadCodec {
        AeadCodec::new(&self.server_to_client, AAD_SERVER_TO_CLIENT)
    }

    /// Decrypts the client -> server direction.
    pub fn server_receiver(&self) -> AeadCodec {
        AeadCodec::new(&self.client_to_server, AAD_CLIENT_TO_SERVER)
    }
}

/// Stateful ChaCha20-Poly1305 framing for one direction of an established session.
///
/// Frames are `u32 big-endian ciphertext length || ciphertext || 16-byte tag`.
/// The nonce is an implicit frame counter starting at zero for each session and
/// direction. Using each counter value exactly once is what makes tampering,
/// duplication, reordering, and cross-session replay fail authentication.
pub struct AeadCodec {
    cipher: ChaCha20Poly1305,
    aad: &'static [u8],
    counter: u64,
}

impl AeadCodec {
    fn new(key: &[u8; KEY_LEN], aad: &'static [u8]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(key)),
            aad,
            counter: 0,
        }
    }

    fn nonce_bytes(&self) -> [u8; AEAD_NONCE_LEN] {
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce[4..].copy_from_slice(&self.counter.to_be_bytes());
        nonce
    }

    fn advance(&mut self) -> Result<(), FrameError> {
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| FrameError::Crypto("nonce counter exhausted".into()))?;
        Ok(())
    }

    /// Serializes and encrypts one message into a length-prefixed frame.
    pub fn seal<T: Serialize>(&mut self, value: &T) -> Result<Vec<u8>, FrameError> {
        let plaintext = bincode::serialize(value).map_err(|e| FrameError::Encode(e.to_string()))?;
        if plaintext.len() > MAX_FRAME_LEN {
            return Err(FrameError::TooLarge(plaintext.len()));
        }
        let nonce_bytes = self.nonce_bytes();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad: self.aad,
                },
            )
            .map_err(|_| FrameError::Crypto("encryption failed".into()))?;
        self.advance()?;

        let mut frame = Vec::with_capacity(4 + ciphertext.len());
        frame.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        frame.extend_from_slice(&ciphertext);
        Ok(frame)
    }

    /// Tries to decrypt one complete frame from the front of `buf`.
    ///
    /// Returns `Ok(None)` until a complete frame is buffered. A frame that fails
    /// authentication, or arrives out of order, returns `Err(FrameError::Crypto)`
    /// and the caller must terminate the connection.
    pub fn open<T: DeserializeOwned>(
        &mut self,
        buf: &mut Vec<u8>,
    ) -> Result<Option<T>, FrameError> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if len < AEAD_TAG_LEN {
            return Err(FrameError::Decode("encrypted frame is too short".into()));
        }
        if len > MAX_ENCRYPTED_FRAME_LEN {
            return Err(FrameError::TooLarge(len));
        }
        if buf.len() < 4 + len {
            return Ok(None);
        }

        let nonce_bytes = self.nonce_bytes();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &buf[4..4 + len],
                    aad: self.aad,
                },
            )
            .map_err(|_| {
                FrameError::Crypto(
                    "frame failed authentication (tampered, replayed, or out of order)".into(),
                )
            })?;
        let value =
            bincode::deserialize::<T>(&plaintext).map_err(|e| FrameError::Decode(e.to_string()))?;
        buf.drain(..4 + len);
        self.advance()?;
        Ok(Some(value))
    }
}

/// Errors produced while framing or (de)serializing protocol messages.
#[derive(Debug)]
pub enum FrameError {
    Io(std::io::Error),
    /// A frame header announced a payload larger than [`MAX_FRAME_LEN`].
    TooLarge(usize),
    Encode(String),
    Decode(String),
    /// Encryption, decryption, or authentication of a session frame failed.
    Crypto(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "I/O error: {e}"),
            FrameError::TooLarge(len) => {
                write!(f, "frame of {len} bytes exceeds the limit")
            }
            FrameError::Encode(e) => write!(f, "could not encode message: {e}"),
            FrameError::Decode(e) => write!(f, "could not decode message: {e}"),
            FrameError::Crypto(e) => write!(f, "session security error: {e}"),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FrameError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for FrameError {
    fn from(e: std::io::Error) -> Self {
        FrameError::Io(e)
    }
}

/// Serializes a message into a length-prefixed frame.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, FrameError> {
    let payload = bincode::serialize(value).map_err(|e| FrameError::Encode(e.to_string()))?;
    if payload.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(payload.len()));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Tries to decode one complete frame from the front of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed. On success the consumed bytes are
/// removed from `buf`; on error `buf` is left untouched.
pub fn try_decode_frame<T: DeserializeOwned>(buf: &mut Vec<u8>) -> Result<Option<T>, FrameError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 {
        return Err(FrameError::Decode("empty frame".into()));
    }
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let value = bincode::deserialize::<T>(&buf[4..4 + len])
        .map_err(|e| FrameError::Decode(e.to_string()))?;
    buf.drain(..4 + len);
    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip_for_every_message_kind() {
        let messages: Vec<ClientMessage> = vec![
            ClientMessage::Input(InputEvent::Key {
                key: KeyCode::MetaLeft,
                pressed: true,
            }),
            ClientMessage::Input(InputEvent::MouseMove { dx: -12, dy: 34 }),
            ClientMessage::Input(InputEvent::MouseButton {
                button: MouseButton::Forward,
                pressed: false,
            }),
            ClientMessage::Input(InputEvent::Scroll { dx: 1, dy: -2 }),
            ClientMessage::ReleaseAll,
            ClientMessage::Ping,
        ];

        for message in messages {
            let frame = encode_frame(&message).unwrap();
            let mut buf = frame;
            let decoded: ClientMessage = try_decode_frame(&mut buf).unwrap().unwrap();
            assert_eq!(decoded, message);
            assert!(buf.is_empty());
        }
    }

    #[test]
    fn handshake_round_trip() {
        let hello = ClientHandshake::Hello {
            version: PROTOCOL_VERSION,
            client_name: "test-client".into(),
            nonce: [7; NONCE_LEN],
        };
        let mut buf = encode_frame(&hello).unwrap();
        let decoded: ClientHandshake = try_decode_frame(&mut buf).unwrap().unwrap();
        assert_eq!(decoded, hello);

        let welcome = ServerHandshake::Welcome {
            server_name: "ubuntu".into(),
        };
        let mut buf = encode_frame(&welcome).unwrap();
        let decoded: ServerHandshake = try_decode_frame(&mut buf).unwrap().unwrap();
        assert_eq!(decoded, welcome);
    }

    #[test]
    fn decodes_when_fed_partial_and_multiple_frames() {
        let first = ClientMessage::Ping;
        let second = ClientMessage::Input(InputEvent::MouseMove { dx: 5, dy: 6 });
        let mut stream = encode_frame(&first).unwrap();
        stream.extend_from_slice(&encode_frame(&second).unwrap());

        let mut buf = Vec::new();
        let mut decoded = Vec::new();
        for byte in stream {
            buf.push(byte);
            while let Some(message) = try_decode_frame::<ClientMessage>(&mut buf).unwrap() {
                decoded.push(message);
            }
        }
        assert_eq!(decoded, vec![first, second]);
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_oversized_frame_without_waiting_for_payload() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_FRAME_LEN + 1) as u32).to_be_bytes());
        let err = try_decode_frame::<ClientMessage>(&mut buf).unwrap_err();
        assert!(matches!(err, FrameError::TooLarge(_)));
    }

    #[test]
    fn rejects_empty_frame() {
        let mut buf = vec![0, 0, 0, 0];
        assert!(matches!(
            try_decode_frame::<ClientMessage>(&mut buf),
            Err(FrameError::Decode(_))
        ));
    }

    #[test]
    fn auth_proof_binds_token_and_both_nonces() {
        let client_nonce = [1u8; NONCE_LEN];
        let server_nonce = [2u8; NONCE_LEN];
        let proof = auth_proof("correct horse", &client_nonce, &server_nonce);

        assert!(verify_proof(
            "correct horse",
            &client_nonce,
            &server_nonce,
            &proof
        ));
        assert!(!verify_proof(
            "wrong horse",
            &client_nonce,
            &server_nonce,
            &proof
        ));
        assert!(!verify_proof(
            "correct horse",
            &[9u8; NONCE_LEN],
            &server_nonce,
            &proof
        ));
        assert!(!verify_proof(
            "correct horse",
            &client_nonce,
            &[9u8; NONCE_LEN],
            &proof
        ));
    }

    #[test]
    fn every_key_is_listed_once() {
        let mut all = KeyCode::ALL.to_vec();
        let count = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), count);
    }

    fn test_keys() -> SessionKeys {
        derive_session_keys("correct horse", &[1; NONCE_LEN], &[2; NONCE_LEN])
    }

    #[test]
    fn encrypted_session_frames_round_trip_in_both_directions() {
        let keys = test_keys();
        let mut c2s_send = keys.client_sender();
        let mut c2s_recv = keys.server_receiver();
        let mut s2c_send = keys.server_sender();
        let mut s2c_recv = keys.client_receiver();

        let input = ClientMessage::Input(InputEvent::MouseMove { dx: -4, dy: 9 });
        let mut buf = c2s_send.seal(&input).unwrap();
        // Wire payload is the plaintext plus a 16-byte tag.
        let payload_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        assert_eq!(
            payload_len,
            bincode::serialized_size(&input).unwrap() as usize + AEAD_TAG_LEN
        );
        assert_eq!(
            c2s_recv.open::<ClientMessage>(&mut buf).unwrap(),
            Some(input)
        );
        assert!(buf.is_empty());

        let mut buf = s2c_send.seal(&ServerMessage::Pong).unwrap();
        assert_eq!(
            s2c_recv.open::<ServerMessage>(&mut buf).unwrap(),
            Some(ServerMessage::Pong)
        );
    }

    #[test]
    fn encrypted_session_handles_partial_and_pipelined_frames() {
        let keys = test_keys();
        let mut send = keys.client_sender();
        let mut recv = keys.server_receiver();

        let first = ClientMessage::Ping;
        let second = ClientMessage::Input(InputEvent::Scroll { dx: 0, dy: 3 });
        let mut wire = send.seal(&first).unwrap();
        wire.extend_from_slice(&send.seal(&second).unwrap());

        let mut buf = Vec::new();
        let mut decoded = Vec::new();
        for byte in wire {
            buf.push(byte);
            while let Some(message) = recv.open::<ClientMessage>(&mut buf).unwrap() {
                decoded.push(message);
            }
        }
        assert_eq!(decoded, vec![first, second]);
        assert!(buf.is_empty());
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let keys = test_keys();
        let mut send = keys.client_sender();
        let mut recv = keys.server_receiver();

        let mut frame = send.seal(&ClientMessage::Ping).unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        let err = recv.open::<ClientMessage>(&mut frame).unwrap_err();
        assert!(matches!(err, FrameError::Crypto(_)));
    }

    #[test]
    fn replayed_frame_is_rejected() {
        let keys = test_keys();
        let mut send = keys.client_sender();
        let mut recv = keys.server_receiver();

        let frame = send.seal(&ClientMessage::Ping).unwrap();
        let mut first = frame.clone();
        assert_eq!(
            recv.open::<ClientMessage>(&mut first).unwrap(),
            Some(ClientMessage::Ping)
        );

        // Replaying the exact same bytes uses a nonce that was already consumed.
        let mut replayed = frame;
        let err = recv.open::<ClientMessage>(&mut replayed).unwrap_err();
        assert!(matches!(err, FrameError::Crypto(_)));
    }

    #[test]
    fn direction_keys_are_not_interchangeable() {
        let keys = test_keys();
        let mut client_send = keys.client_sender();
        let mut client_recv = keys.client_receiver();

        let mut frame = client_send.seal(&ClientMessage::Ping).unwrap();
        let err = client_recv.open::<ClientMessage>(&mut frame).unwrap_err();
        assert!(matches!(err, FrameError::Crypto(_)));
    }

    #[test]
    fn wrong_token_or_nonces_cannot_decrypt() {
        let keys = test_keys();
        let mut send = keys.client_sender();
        let mut recv =
            derive_session_keys("wrong horse", &[1; NONCE_LEN], &[2; NONCE_LEN]).server_receiver();

        let mut frame = send.seal(&ClientMessage::Ping).unwrap();
        let err = recv.open::<ClientMessage>(&mut frame).unwrap_err();
        assert!(matches!(err, FrameError::Crypto(_)));
    }

    #[test]
    fn session_keys_debug_does_not_leak_material() {
        let text = format!("{:?}", test_keys());
        assert_eq!(text, "SessionKeys(<redacted>)");
    }

    /// Locks the wire-level crypto to the values documented in docs/PROTOCOL.md.
    /// If this test fails, the protocol changed incompatibly: bump PROTOCOL_VERSION.
    #[test]
    fn known_answer_vectors_match_the_documented_protocol() {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        let token = "keybeam-test-vector";
        let client_nonce: [u8; NONCE_LEN] = std::array::from_fn(|i| i as u8);
        let server_nonce: [u8; NONCE_LEN] = std::array::from_fn(|i| (i + 16) as u8);

        assert_eq!(
            hex(&auth_proof(token, &client_nonce, &server_nonce)),
            "80b4ddb996ea21592912b1515bf5ce073b054f8d49b0c1af23fbc27392603f49"
        );

        let keys = derive_session_keys(token, &client_nonce, &server_nonce);
        assert_eq!(
            hex(&keys.client_to_server),
            "427cbb069a30be8b1b16c09e90b03f6f93d9f41167c5e0e668c2d15e1a6bac95"
        );
        assert_eq!(
            hex(&keys.server_to_client),
            "b8c49eb708a19ca554f5b75202910c0999b0d156ed26edcb7f907fe3add1ae79"
        );
    }
}
