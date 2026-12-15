# Keybeam Architecture

This document describes how Keybeam is put together, why it is split into layers, and how each
part maps to the SOLID principles. It is the reference for anyone adding platforms, changing the
protocol, or reviewing the design.

## 1. Design goals

1. **Platform-agnostic core.** Client and server may run on macOS, Linux, or Windows in the future.
   Only the two ends of the data path — input capture and input injection — are OS-specific.
2. **Traffic is hostile until the token proves otherwise.** The network layer only accepts
   authenticated, encrypted, ordered frames.
3. **Input can never stay stuck.** Every path that ends a capture or a session releases all held
   keys and buttons.
4. **Testable without hardware.** State machines depend on traits and generic streams, so unit
   tests exercise real protocol logic with fakes and in-memory duplex pipes — no `/dev/uinput`,
   no CGEventTap, no sockets.
5. **UI shells are replaceable.** The client's iced GUI and the server's system-tray icon are
   presentation layers over an application core. The server tray is optional (`--headless`).

## 2. Layered view

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ PRESENTATION                                                                │
│   client: app.rs (iced widgets, messages, view mapping)                     │
│   server: tray/ (tray menu, status items)                                   │
├─────────────────────────────────────────────────────────────────────────────┤
│ APPLICATION / USE CASES                                                     │
│   client: controller.rs (connection + capture state machines)               │
│   server: session.rs (handshake + encrypted message loop), status.rs        │
├─────────────────────────────────────────────────────────────────────────────┤
│ PORTS (traits owned by the layer above, implemented below)                  │
│   client: ConnectionPort, CapturePort, CaptureSession, CaptureOutput        │
│   server: InputInjector                                                     │
├─────────────────────────────────────────────────────────────────────────────┤
│ INFRASTRUCTURE                                                              │
│   client: transport.rs (TCP, handshake, heartbeat, reader thread)           │
│           capture/macos.rs (CGEventTap), capture/unsupported.rs             │
│   server: listener.rs (TCP accept loop, busy gate), injector/uinput.rs,     │
│           tray/linux.rs (ksni D-Bus StatusNotifierItem), *_/unsupported.rs  │
├─────────────────────────────────────────────────────────────────────────────┤
│ PROTOCOL / DOMAIN (crate keybeam-protocol)                                  │
│   messages, key codes, framing, HMAC auth proof, session key derivation,    │
│   ChaCha20-Poly1305 frame codec                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

**Dependency rule:** arrows only point inward/downward. The protocol crate depends on nothing but
serialization and crypto libraries. Application layers depend on ports, never on concrete
infrastructure. Infrastructure implements ports. Composition roots (`client/src/app.rs::App::new`
and `server/src/main.rs::run`) construct concrete types and wire them together.

An important nuance on the server: the tray is presentation (it reads status and sends control
requests), while `listener.rs` is transport infrastructure (sockets). They meet only through
`status.rs` (`StatusHandle` and the `ServerControl` channel), so neither knows the other.

## 3. Module map

### 3.1 `crates/protocol` — shared protocol / domain

| Item | Responsibility |
|---|---|
| `KeyCode`, `MouseButton`, `InputEvent` | Platform-independent input model. |
| `ClientHandshake`, `ServerHandshake` | Plaintext handshake messages. |
| `ClientMessage`, `ServerMessage` | Encrypted session messages (`Input`, `ReleaseAll`, `Ping` / `Pong`). |
| `encode_frame`, `try_decode_frame` | Plaintext length-prefixed framing (handshake only). |
| `auth_proof`, `verify_proof` | HMAC-SHA256 challenge-response over both nonces; constant-time verification. |
| `derive_session_keys`, `SessionKeys` | Per-session, per-direction key derivation; redacted `Debug`. |
| `AeadCodec` | Stateful ChaCha20-Poly1305 seal/open with implicit frame counters. |
| `FrameError` | Unified error type (`Io`, `TooLarge`, `Encode`, `Decode`, `Crypto`). |

No OS, UI, socket, or async-runtime dependencies. Tests cover framing edge cases, crypto
round-trips, tampering, replay, direction separation, and known-answer vectors.

### 3.2 `crates/client`

| File | Layer | Responsibility |
|---|---|---|
| `main.rs` | Composition (CLI) | Parse flags/env, launch the iced application. |
| `app.rs` | Presentation + composition root | iced state (`App`), message enum, view functions, iced subscription bridging backend events. Builds `TcpTransport`, `SystemCapture`, and `Controller` in `App::new`. |
| `controller.rs` | Application | All client policy: connect/disconnect, capture lifecycle, notices, event counter. Defines `ConnectionPort`, `CapturePort` consumers, event types, and `LiveCaptureOutput` adapter. No iced, sockets, or FFI. |
| `transport.rs` | Infrastructure | Implements `ConnectionPort`. Owns the network thread, synchronously sends handshake, derives keys, runs ping/stats loop, spawns a reader thread for encrypted `Pong` frames and peer-loss detection. Also owns `NetCommand`. |
| `capture/mod.rs` | Ports | `CapturePort`, `CaptureSession`, `CaptureOutput` traits; selects `SystemCapture` per target. |
| `capture/macos.rs` | Infrastructure | Active `CGEventTap` via raw CoreGraphics/CoreFoundation/ApplicationServices FFI. Translates keycodes, modifier flag changes, mouse deltas/buttons, and wheel events; swallows them locally; handles hotkey and tap re-enable; reports lifecycle via `CaptureOutput`. |
| `capture/unsupported.rs` | Infrastructure stub | `CapturePort` that fails `start` with a clear message on platforms without a backend yet. |

### 3.3 `crates/server`

| File | Layer | Responsibility |
|---|---|---|
| `main.rs` | Composition root | Builds `SystemInjector`, binds `TcpListener`, decides tray vs. headless, generates a token if needed, wires status/control/exit channels, runs `accept_loop` and exit handling. |
| `session.rs` | Application | Protocol state machine generic over `AsyncRead + AsyncWrite + Unpin` and `InputInjector`: authenticated handshake → encrypted message loop → guaranteed release-all. Rejects busy clients, version mismatches, bad proofs. |
| `injector/mod.rs` | Port | `InputInjector` trait + `SystemInjector` selection per target. |
| `injector/uinput.rs` | Infrastructure (Linux) | Two virtual devices via `/dev/uinput` (keyboard + mouse). Exhaustive `KeyCode → evdev` mapping, idempotent press/release tracking, clamping, `release_all`. |
| `injector/unsupported.rs` | Infrastructure stub | `new()` fails with "no backend for this platform yet", letting the rest of the server compile and run on macOS/Windows. |
| `listener.rs` | Infrastructure | TCP accept loop; one-controller busy gate (`AtomicBool` + spawned tasks); handles tray `ServerControl::ReleaseAll`; updates `StatusHandle`; logs. |
| `status.rs` | Shared application state | `StatusSnapshot`, `ConnectionInfo`, `StatusHandle` (thread-safe), `ServerControl` enum. |
| `tray/mod.rs` | Presentation port | `TrayArgs`, cfg-selected `spawn`/`TrayHandle`. |
| `tray/linux.rs` | Infrastructure/presentation (Linux) | `ksni` StatusNotifierItem tray: live status, Show shared token, Release all held keys and buttons, Exit. Polls `StatusHandle` every 500 ms to refresh. |
| `tray/unsupported.rs` | Stub | `spawn` returns `Err`, causing main to run headless with a warning. |

## 4. Runtime flows

### 4.1 Client connection and control

```text
App::new (iced boot)
  ├─ unbounded channel (events_tx/events_rx) for AppEvent
  ├─ TcpTransport::spawn(events_tx.clone())        → Arc<dyn ConnectionPort>
  ├─ SystemCapture::new()                          → Arc<dyn CapturePort>
  └─ Controller::new(connection, capture, events_tx)
        └─ builds LiveCaptureOutput { connection, events_tx } → Arc<dyn CaptureOutput>

User clicks Connect
  app.update → controller.toggle_connection(address, token)
    → validates address + non-empty token
    → ConnectionState::Connecting
    → ConnectionPort::connect → std mpsc NetCommand → network thread

Network thread
  TcpStream::connect_timeout → TCP_NODELAY
  plaintext handshake: Hello → Challenge → Auth(proof) → Welcome
  derive_session_keys(token, client_nonce, server_nonce)
  spawn reader thread (client_receiver codec, 8 s read timeout)
  emit NetworkEvent::Connected { server_name }
  loop select-like: recv_timeout(cmds) until next ping/stats tick
    Input(ev)        → AeadCodec::seal(ClientMessage::Input(ev)) → write
    ReleaseAll       → seal(ClientMessage::ReleaseAll) → write
    every 2 s        → seal(ClientMessage::Ping) → write; expect Pong
    every 1 s        → emit NetworkEvent::Stats { events_sent }
  reader sees EOF/timeout/tamper → NetCommand::PeerClosed { session_id, reason }

User clicks Start control
  controller.toggle_capture
    → capture.start(output) [SystemCapture checks AXIsProcessTrusted]
    → thread creates active session CGEventTap, pumps CFRunLoop in 50 ms slices
    → CaptureEvent::Started → controller phase Active

Each captured event (capture thread)
  app.rs tap callback → InputEvent → CaptureOutput::input
    → LiveCaptureOutput → ConnectionPort::send_input → network thread (direct, off UI thread)

Stop paths
  Hotkey Ctrl+Option+Esc / UI button / Disconnect / network drop
    → session.stop() (AtomicBool stop flag)
    → tap disabled, CGEventTapEnable(false), CFRelease
    → CaptureOutput::release_all() → NetCommand::ReleaseAll
    → CaptureEvent::Stopped → controller phase Idle, session dropped
```

State machine — connection:

```text
Disconnected ──connect()──▶ Connecting ──NetworkEvent::Connected──▶ Connected
      ▲                            │                                    │
      │                            ├─ConnectFailed(reason)──▶ Disconnected
      │                            └─Disconnected (rare) ──▶ Disconnected
      │                                                                 │
      └──────────── NetworkEvent::Disconnected ◀── disconnect() ── Disconnecting
```

State machine — capture (`CapturePhase`):

```text
Idle ──start() ok──▶ Starting ──CaptureEvent::Started──▶ Active
 ▲                      │                                   │
 │                      ├─CaptureEvent::Failed─▶ Idle       │ toggle_capture()/disconnect/network loss
 │                      └─stop requested ─▶ Stopping        ▼
 └──────────── CaptureEvent::Stopped / Failed ──────── Stopping
```

Rules enforced by `Controller`:

- Capture only starts while `Connected`; a second start while `Starting/Active/Stopping` is ignored.
- Requesting stop during `Starting` keeps the phase at `Stopping`; a late `Started` event is ignored.
- `NetworkEvent::Disconnected` always requests capture stop and drops the connection state.
- `AppEvent::Network` / `Capture` variants are injected from infrastructure through the same
  unbounded channel the iced subscription renders; the controller is the single writer of state.
- `CaptureFailed`/`Stopped` clear the stored session handle (dropping `StopFlag` also sets the stop
  flag, so no thread can outlive its owner silently).

### 4.2 Server session and tray

```text
main::run
  ├─ SystemInjector::new()            (Linux: creates virtual keyboard + mouse)
  ├─ TcpListener::bind
  ├─ StatusHandle::new(server_name, listen_addr)
  ├─ channels: control (ServerControl), exit (())
  ├─ tray::spawn(TrayArgs { status, token, control_tx, exit_tx })   unless --headless / unavailable
  └─ tokio::select! { accept_loop(...), exit_rx.recv() }

accept_loop
  select! {
    listener.accept() →
        busy.swap(true)?  → spawn reject_busy (plaintext Denied after reading Hello)
        else              → spawn serve_connection { handshake → message_loop → release_all → busy=false }
    control_rx.recv() →
        ServerControl::ReleaseAll → injector.lock().await.release_all()
  }

serve_connection (per client task)
  handshake:
    read Hello; check version; generate server nonce
    send Challenge; read Auth; verify HMAC proof (constant time)
    send Welcome; derive session keys
  status.set_connected(client_name, peer); log
  message_loop:
    receiver = keys.server_receiver(); sender = keys.server_sender()
    loop read_encrypted::<ClientMessage> with 8 s idle timeout
      Input(ev) → injector.lock().await.apply(ev)
      ReleaseAll → injector.lock().await.release_all()
      Ping → write_encrypted(Pong)
    on exit (EOF / timeout / crypto error / protocol error / inject error):
      injector.lock().await.release_all()      ← always, even on tampered frame
  status.set_disconnected(); log; busy = false

Tray
  menu callbacks mutate tray state or send on control_tx / exit_tx (non-blocking)
  polling task every 500 ms: status.snapshot() changed → handle.update(...) → SNI host refreshes
  Exit → exit_tx.send(()) → main's select exits → accept_loop future dropped → tray.shutdown().await
        → runtime drop closes uinput fds (kernel releases any held keys)
```

The server's injector is shared as `Arc<tokio::sync::Mutex<I>>` between connection tasks and the
control handler. Locking is brief and only around device emission/release-all, never across I/O.

## 5. SOLID principles in Keybeam

| Principle | Where it shows up |
|---|---|
| **S — Single responsibility** | `protocol` only encodes/encrypts; `session.rs` only enforces handshake/session rules; `listener.rs` only handles sockets/policy/logging; `injector/uinput.rs` only translates events to evdev; `controller.rs` only decides client state transitions; `app.rs` only renders and forwards intents; `capture/macos.rs` only talks to CoreGraphics and translates events; tray code only presents/menu-acts. Each file has one reason to change. |
| **O — Open/closed** | New capture platforms implement `CapturePort` and are selected by cfg in `capture/mod.rs`; new injection platforms implement `InputInjector` and are selected in `injector/mod.rs`; new tray platforms replace `tray/<os>.rs`. None of these require edits to `controller.rs`, `session.rs`, `listener.rs`, `protocol`, or either UI. `KeyCode::ALL` is generated from the same macro as the enum, and server mappings are exhaustive matches, so extending keys forces completion at compile time. |
| **L — Liskov substitution** | Any `CapturePort`/`CaptureSession` implementation must return a stop handle whose `stop()` is idempotent and non-blocking, and must emit exactly one `Started`/`Failed` and one `Stopped` per start; `FakeCapture` in the controller tests obeys the same contract. Any `InputInjector` must treat duplicate press/release idempotently and make `release_all()` safe to call at any time; `FakeInjector` in session tests and `UinputInjector` both satisfy this. The unsupported stubs fail at construction/start with an explicit error instead of pretending to work (no silent partial behavior). |
| **I — Interface segregation** | The capture backend receives only `CaptureOutput` (`input`, `release_all`, `notify`), not the controller or connection internals. `ConnectionPort` exposes only four operations. `InputInjector` has only `apply` and `release_all`. Tray code depends on `StatusHandle` + two channels instead of the listener or injector. The protocol is split into handshake vs. session messages and plaintext vs. AEAD framing, so callers cannot mix them accidentally. |
| **D — Dependency inversion** | High-level policy owns the abstractions: `Controller` holds `Arc<dyn ConnectionPort>` and `Arc<dyn CapturePort>`; `session::handshake` / `message_loop` are generic over `AsyncRead + AsyncWrite + Unpin` and `&Mutex<impl InputInjector>`; `listener::accept_loop` is generic over `impl InputInjector`. Concrete `TcpTransport`, `SystemCapture`, `SystemInjector`, and tray backend are chosen only in composition roots (`App::new`, `server::main::run`). Tests inject fakes and `tokio::io::duplex` streams, proving the inversion is real. |

Additional supporting practices:

- **Composition root:** all `new()` / `spawn()` wiring lives at the edges; application modules never
  construct infrastructure.
- **Ports are small and named after the application's needs**: `send_input`, `release_all`,
  `is_ready`, `start`, `open_permission_settings`, `apply`.
- **Errors are values**: fallible operations return `Result<_, String>`/`io::Result`/`FrameError`;
  denial reasons are typed protocol messages, not panics. FFI callbacks avoid panics; thread
  failures are reported as `CaptureEvent::Failed`.
- **Security is centralized**: key derivation and AEAD framing exist once in
  `keybeam-protocol::AeadCodec`; session and transport only call them. `SessionKeys` implements a
  redacted `Debug`.

## 6. Concurrency and ownership

Client threads/tasks:

| Owner | Role |
|---|---|
| iced main thread | Runs `App::update`/`view`, receives `AppEvent` via `Subscription::run_with` stream. |
| network thread (`keybeam-net`) | Owns the TCP write side, performs handshake and ping/stats timing using `recv_timeout`. |
| reader thread (`keybeam-net-rx`) | Owns a cloned socket plus the client receive `AeadCodec`; parses `Pong`, detects EOF/timeouts/tamper, wakes the network thread via `PeerClosed { session_id, reason }`. |
| capture thread (`keybeam-capture`) | Owns the CFRunLoop and event tap; translates and forwards events directly through `CaptureOutput`. |
| iced subscription stream | One-shot `UnboundedReceiver<AppEvent>` unfolded into a `Stream`; identity is constant for the app lifetime. |

Session IDs (monotonic `u64`) prevent a stale `PeerClosed` from a previous connection from ending
a freshly started session. `Session::shutdown` sets the closing flag *before* `shutdown(Both)`, so
the reader exits silently on intentional closes; reader joins are bounded by socket shutdown.

Server tasks:

| Task | Role |
|---|---|
| main task | `select!` between `accept_loop` and tray exit request. |
| accept loop | Accepts sockets and tray control commands; keeps the `busy` flag. |
| per-client task | `serve_connection`: handshake, status publish, encrypted loop, cleanup, busy release. |
| reject task | Brief task replying "busy" to extra controllers. |
| tray poll task | Mirrors `StatusHandle` changes into ksni every 500 ms. |
| ksni service | D-Bus object serving the StatusNotifierItem. |

## 7. Testing seams

| Layer | Test style | Examples |
|---|---|---|
| protocol | Pure unit tests | framing partial/oversize, auth proof, AEAD round-trip, tamper/replay/direction isolation, known-answer vectors. |
| client controller | Fakes implementing `ConnectionPort`/`CapturePort`/`CaptureSession`/`CaptureOutput` | connect validation, event counter, capture failure, disconnect-while-capturing ordering, stop-during-start, restart. |
| client capture (macOS) | Pure mapping tests | keycode mapping, modifier/Caps Lock tracking, scroll accumulation. |
| client transport | Pure helper tests + real-loopback mock peer | address parsing, display-name sanitizing; full encrypted session over `127.0.0.1` (connect, input, release, heartbeat, stats, disconnect) and wrong-token denial. |
| server session | `tokio::io::duplex` + `FakeInjector` | full handshake (good/wrong token/version mismatch), encrypted input + Pong, release on close/timeout/tamper/replay, busy denial. |
| server listener | Real loopback TCP + `FakeInjector` | one controller at a time, busy denial, tray-style `ReleaseAll`, status publish/clear, slot reuse. |
| server tray/launcher | Pure helper tests | underscore escaping, status formatting, token generation. |

Because `session.rs` and `listener.rs` are platform-independent, these tests run on macOS as well
as Linux.

## 8. Where to read next

- Wire details and test vectors: [PROTOCOL.md](PROTOCOL.md)
- Threat model and hardening: [SECURITY.md](SECURITY.md)
- Adding platforms/backends step by step: [EXTENDING.md](EXTENDING.md)
- Build, test, and manual verification: [DEVELOPMENT.md](DEVELOPMENT.md)
