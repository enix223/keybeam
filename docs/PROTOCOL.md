# Keybeam Wire Protocol (v1)

Reference for the messages, framing, handshake, cryptography, timers, and limits shared by
`keybeam-client` and `keybeam-server`. The implementation lives in `crates/protocol/src/lib.rs`
and is fuzz-style exercised by its unit tests, including known-answer vectors.

## 1. Transport

- TCP, default port **47777**.
- `TCP_NODELAY` is enabled on both ends.
- The client is the active side (the machine capturing input); the server listens (the machine
  being controlled).
- One controller per server at a time. Every frame, in both directions, is a length-prefixed
  message; there is no interleaving of connection-level framing.

## 2. Framing

All integers on the wire in frame headers are big-endian. Message payloads are encoded with
`bincode` 1.x default configuration (little-endian, fixed-width integers, enum variant as `u32`).

### 2.1 Plaintext frame (handshake only)

```text
+----------------+------------------------------+
| len: u32 (BE)  | payload: bincode(T)          |
+----------------+------------------------------+
```

- `len` is the payload size in bytes; `1 <= len <= 65 536` (`MAX_FRAME_LEN`).
- `len == 0` is a protocol error.
- A frame announcing `len > 65 536` is rejected from the header alone, before buffering the payload.

### 2.2 Encrypted frame (after `Welcome`)

```text
+----------------+--------------------------------------------+
| len: u32 (BE)  | ciphertext (plaintext_len bytes) || tag (16) |
+----------------+--------------------------------------------+
```

- `len` counts ciphertext + Poly1305 tag: `16 <= len <= 65 552` (`MAX_ENCRYPTED_FRAME_LEN`).
- Plaintext is the `bincode` encoding of `ClientMessage` or `ServerMessage`; plaintext length is
  bounded by `MAX_FRAME_LEN`.
- The nonce is implicit (see §4); it is **not** on the wire.

## 3. Handshake

A shared token is always required. Both sides generate a fresh 16-byte nonce per attempt.

```text
client                                                     server
  |-- TCP connect ------------------------------------------->|
  |                                                          |
  |-- ClientHandshake::Hello { version, client_name, nonce } ->|   plaintext frame
  |                                                          |   check version
  |<- ServerHandshake::Challenge { nonce } -------------------|   fresh server nonce
  |                                                          |
  |   proof = auth_proof(token, client_nonce, server_nonce)  |
  |-- ClientHandshake::Auth { proof } ----------------------->|   constant-time verify
  |                                                          |   derive session keys
  |<- ServerHandshake::Welcome { server_name } ---------------|   or Denied { reason }
  |                                                          |
  |== encrypted session frames (ClientMessage / ServerMessage) ==>|
```

### 3.1 Messages

```rust
enum ClientHandshake {
    Hello { version: u16, client_name: String, nonce: [u8; 16] },
    Auth  { proof: [u8; 32] },
}

enum ServerHandshake {
    Challenge { nonce: [u8; 16] },
    Welcome   { server_name: String },
    Denied    { reason: String },
}
```

### 3.2 Rules and refusal cases

| Situation | Server behaviour |
|---|---|
| First frame is `Auth` instead of `Hello` | `Denied("Expected a Hello message.")`, close. |
| `Hello.version != PROTOCOL_VERSION` | `Denied("Protocol version mismatch: ...")` before sending a `Challenge`. |
| Missing/invalid `Auth` after `Challenge` | `Denied("Expected an Auth message.")` / `Denied("Authentication failed: the shared token does not match.")`, close. |
| Second controller while one session is active | Server reads the client's `Hello`, then `Denied("Another controller is already connected to this server. Close it and try again.")`, close. |
| Handshake message not received within 5 s | Connection closed. |
| No response to socket write within 5 s | Connection closed. |
| Client closes mid-handshake | Connection closed. |

Both sides sanitize `client_name`/log-facing names: ASCII graphic characters and spaces only,
trimmed, maximum 48 characters, fallback `keybeam-client`.

The client expects the server to send a `Challenge`; a `Welcome` without a challenge is treated as a
protocol mismatch error (catches an outdated server). A second `Challenge` is also an error.

## 4. Cryptography

### 4.1 Primitives

| Purpose | Algorithm |
|---|---|
| Proof of token knowledge / KDF | HMAC-SHA256 |
| Session encryption + authentication | ChaCha20-Poly1305 (RFC 8439), 256-bit key, 96-bit nonce, 128-bit tag |
| Nonces | 16 random bytes per side per session (OS-backed `rand::thread_rng`) |

Token bytes are `token.as_bytes()` after trimming surrounding whitespace (server and client both
trim before use). A submitted proof is checked by recomputing the HMAC and comparing the two
32-byte values in constant time (`verify_proof` / `constant_time_eq`).

### 4.2 Proof

```text
proof = HMAC-SHA256(key = token, msg = "keybeam-auth-v1" || client_nonce || server_nonce)
```

- The proof binds the token to both nonces, so a captured proof cannot be replayed against a
  different challenge.
- The server uses a fresh random `server_nonce` for every handshake that passes the version check;
  a failed proof closes the connection.

### 4.3 Session keys

```text
key_c2s = HMAC-SHA256(key = token, msg = "keybeam-key-c2s-v1" || client_nonce || server_nonce)
key_s2c = HMAC-SHA256(key = token, msg = "keybeam-key-s2c-v1" || client_nonce || server_nonce)
```

- Distinct labels and direction-specific keys; a frame sealed for one direction cannot open in the
  other.
- Accessors: `SessionKeys::client_sender()` / `server_receiver()` use `key_c2s`;
  `server_sender()` / `client_receiver()` use `key_s2c`.
- `SessionKeys`'s `Debug` output is redacted (`SessionKeys(<redacted>)`).

### 4.4 AEAD frame protection

For each direction, `AeadCodec` holds a 64-bit frame counter starting at 0.

```text
nonce = 0x00000000 || counter.to_be_bytes()          (12 bytes)
aad   = b"keybeam-c2s-v1"   for client -> server
        b"keybeam-s2c-v1"   for server -> client
ct    = ChaCha20-Poly1305.seal(key, nonce, aad, bincode(message))
frame = u32_be(ct.len) || ct
```

- Sender increments its counter after sealing; receiver increments only after a frame decrypts and
  deserializes successfully. Counter exhaustion is an error (unreachable in practice).
- Receiver rejects frame lengths `< 16` or `> 65 552`.
- Any authentication failure (modified bytes, replayed frame, skipped/reordered frame, frame sealed
  in the wrong direction, wrong token/nonces) produces `FrameError::Crypto`; the caller must close
  the connection. In Keybeam the server also runs `release_all()` on exit.
- Keys are unique per session because both nonces are fresh random 128-bit values per attempt.

### 4.5 Known-answer test vectors

Inputs used by the `known_answer_vectors_match_the_documented_protocol` test:

```text
token        = "keybeam-test-vector"                       (UTF-8)
client_nonce = 000102030405060708090a0b0c0d0e0f             (16 bytes)
server_nonce = 101112131415161718191a1b1c1d1e1f             (16 bytes)
```

| Value | Hex |
|---|---|
| `auth_proof` | `80b4ddb996ea21592912b1515bf5ce073b054f8d49b0c1af23fbc27392603f49` |
| `key_c2s` | `427cbb069a30be8b1b16c09e90b03f6f93d9f41167c5e0e668c2d15e1a6bac95` |
| `key_s2c` | `b8c49eb708a19ca554f5b75202910c0999b0d156ed26edcb7f907fe3add1ae79` |

Changing any crypto label, input encoding, or formula requires bumping `PROTOCOL_VERSION`.

## 5. Session messages

After `Welcome`, all frames are encrypted with the session keys.

```rust
enum ClientMessage {
    Input(InputEvent),
    ReleaseAll,
    Ping,
}

enum ServerMessage {
    Pong,
}

enum InputEvent {
    Key         { key: KeyCode, pressed: bool },
    MouseMove   { dx: i32, dy: i32 },
    MouseButton { button: MouseButton, pressed: bool },
    Scroll      { dx: i32, dy: i32 },
}

enum MouseButton { Left, Right, Middle, Back, Forward }
```

| Message | Direction | Semantics |
|---|---|---|
| `Input(Key)` | C → S | Press/release a logical key. Server ignores duplicate press of a held key or release of a non-held key (idempotent state tracking). |
| `Input(MouseMove)` | C → S | Relative pointer motion in device units. Server clamps each axis to ±2048 per event; emits `REL_X`/`REL_Y`. |
| `Input(MouseButton)` | C → S | Press/release; server maps `Back` → `BTN_SIDE`, `Forward` → `BTN_EXTRA`; idempotent. |
| `Input(Scroll)` | C → S | Wheel steps; positive `dy` = up (`REL_WHEEL`), positive `dx` = right (`REL_HWHEEL`). Each axis clamped to ±24 per event. |
| `ReleaseAll` | C → S | Release every key/button the server currently believes is held. |
| `Ping` | C → S | Heartbeat; server answers `Pong` and refreshes the idle timer. |
| `Pong` | S → C | Encrypted heartbeat reply; client reader treats 8 s without one as link loss. |

Auto-repeat is intentionally not sent: the server OS repeats a held key. Linux uinput would treat
repeated key-down frames as duplicates anyway.

### 5.1 Key codes

`KeyCode` is a logical key position (USB-HID-like), independent of layout and modifiers. The full
list is `KeyCode::ALL` in `crates/protocol/src/lib.rs`:

- Letters `A`–`Z`, digits `Digit0`–`Digit9`
- `F1`–`F20`
- `Escape`, `Enter`, `Tab`, `Space`, `Backspace`, `Delete`, `Insert`, `Home`, `End`, `PageUp`, `PageDown`, arrows
- `Minus`, `Equal`, `BracketLeft`, `BracketRight`, `Backslash`, `Semicolon`, `Quote`, `Backquote`, `Comma`, `Period`, `Slash`, `IntlBackslash`
- `ControlLeft/Right`, `ShiftLeft/Right`, `AltLeft/Right`, `MetaLeft/Right`
- `CapsLock`, `NumLock`, `ScrollLock`, `PrintScreen`, `Pause`, `Menu`
- Numpad: `Numpad0`–`Numpad9`, `Add`, `Subtract`, `Multiply`, `Divide`, `Decimal`, `Enter`, `Equal`, `Clear`

The server mapping to Linux evdev codes is an exhaustive `match` (compile-time checked against
every variant), and a unit test verifies every protocol key maps to a unique Linux keycode.

## 6. Timers

| Constant | Where | Value | Purpose |
|---|---|---|---|
| `CONNECT_TIMEOUT` | client | 5 s | Per-address TCP connect timeout. |
| `HANDSHAKE_TIMEOUT` | both | 5 s | Wait for each handshake read; client uses it for read/write during handshake. |
| `WRITE_TIMEOUT` / `SESSION_WRITE_TIMEOUT` | both | 5 s | Bound a blocked socket write. |
| `PING_INTERVAL` | client | 2 s | Send `Ping` while connected. |
| `PEER_TIMEOUT` | client | 8 s | Reader socket timeout; no `Pong` within this window ⇒ "server stopped responding". |
| `IDLE_TIMEOUT` | server | 8 s | No complete frame from client within this window ⇒ close session, release all. |
| `STATS_INTERVAL` | client | 1 s | UI event counter update. |

## 7. Limits

| Limit | Value |
|---|---|
| Protocol version | `1` |
| Default TCP port | `47777` |
| Handshake frame payload | ≤ 65 536 bytes |
| Encrypted frame length (ct + tag) | 16 ..= 65 552 bytes |
| Handshake nonce | 16 bytes |
| Auth proof / session keys | 32 bytes |
| AEAD tag | 16 bytes |
| AEAD nonce | 12 bytes |
| Client/server name in logs | ≤ 48 ASCII graphic/space chars |
| Sessions per server | 1 active controller |
| Relative mouse step | ±2048 per event |
| Scroll step | ±24 per event |
| Active connections beyond the first | Rejected during handshake with `Denied` |

## 8. Versioning and compatibility

- `PROTOCOL_VERSION` is exchanged in `Hello`; mismatches are refused with a human-readable
  `Denied` reason.
- Bump `PROTOCOL_VERSION` for any incompatible change: enum layout/variants, labels, KDF/AEAD
  construction, framing, or limits that peers rely on.
- The known-answer test in `crates/protocol` intentionally fails if crypto outputs change without
  updating this document and the version.
- `bincode` 1.x default options are part of the wire format. Pin/verify `bincode` upgrades with the
  round-trip and known-answer tests.
