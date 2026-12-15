# Extending Keybeam to More Platforms

Keybeam is currently implemented as **macOS client → Ubuntu/Linux server**, but the goal is:
client and server each on macOS, Linux, or Windows. The layered design puts every OS-specific
detail behind a small port, so adding a platform is mostly writing one backend module and wiring
its `cfg` selection. This guide covers each extension point, the contracts a backend must honor,
and platform-specific notes.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full layer diagram and SOLID mapping.

```text
Client                                            Server
┌──────────────────────────────┐                  ┌──────────────────────────────┐
│ Controller (unchanged)       │                  │ session.rs (unchanged)       │
│   ├─ ConnectionPort          │                  │   ├─ AsyncRead + AsyncWrite  │
│   └─ CapturePort  ◀── new    │                  │   └─ InputInjector ◀── new   │
│ TcpTransport (unchanged)     │                  │ listener.rs (unchanged)      │
│ app.rs + iced (unchanged)    │                  │ tray/ (optional new backend) │
└──────────────────────────────┘                  └──────────────────────────────┘
```

Pick your extension:

1. [Client capture backend](#1-client-capture-backend) — let another OS act as the controller.
2. [Server injection backend](#2-server-injection-backend) — let another OS be controlled.
3. [Server tray backend](#3-server-tray-backend) — tray UI on another OS.
4. [Protocol additions](#4-protocol-additions) — new keys or event types.

---

## 1. Client capture backend

### 1.1 The port

Defined in `crates/client/src/capture/mod.rs`:

```rust
pub trait CapturePort: Send + Sync + 'static {
    fn is_ready(&self) -> bool;
    fn start(&self, output: Arc<dyn CaptureOutput>) -> Result<Box<dyn CaptureSession>, String>;
    fn open_permission_settings(&self);
}

pub trait CaptureSession: Send + Sync {
    fn stop(&self);
}

pub trait CaptureOutput: Send + Sync {
    fn input(&self, event: InputEvent);      // captured input -> server
    fn release_all(&self);                   // release everything held on the server
    fn notify(&self, event: CaptureEvent);   // Started | Failed { reason } | Stopped { reason }
}
```

The concrete `SystemCapture` type is selected in `capture/mod.rs`:

```rust
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::SystemCapture;

#[cfg(target_os = "windows")]
mod windows;                    // ← new
#[cfg(target_os = "windows")]
pub use windows::SystemCapture; // ← new

#[cfg(target_os = "linux")]
mod linux;                      // ← new
#[cfg(target_os = "linux")]
pub use linux::SystemCapture;   // ← new
```

`SystemCapture::new()` must be callable with no arguments (see `App::new`). Add any OS crate
dependencies under `[target.'cfg(target_os = "…")'.dependencies]` in `crates/client/Cargo.toml`.

### 1.2 Contract (what the controller and UI expect)

1. `is_ready()` is cheap and side-effect free. The UI calls it on every render to decide whether to
   show permission guidance. It must reflect *current* permission state (the user may have just
   granted it in System Settings).
2. `start()` validates readiness and spawns whatever thread/loop the OS needs. It returns quickly
   with either:
   - `Ok(session)`: the capture thread will later emit **exactly one** of
     `CaptureEvent::Started` or `CaptureEvent::Failed { reason }`. If it emitted `Started`, it must
     eventually emit **exactly one** `CaptureEvent::Stopped { reason }` after `stop()`.
   - `Err(reason)`: a user-facing message shown in the UI banner; no events are emitted.
3. `CaptureSession::stop()` is non-blocking and idempotent. It only signals the capture loop.
   Dropping the session handle must also request stop (so capture cannot outlive its owner). It is
   the backend's job to enter `Stopping` cleanly: stop swallowing input, restore local input, then
   emit `Stopped`.
4. While active, the backend **swallows** captured input locally and forwards the protocol
   equivalent via `output.input(...)`. Never send raw characters; only logical `KeyCode`s.
5. Before emitting `Stopped` (and on any abnormal exit, including tap/hook errors after start), call
   `output.release_all()` so the server releases every held key/button.
6. Provide an escape hatch that works even though keyboard and mouse are captured. On macOS this is
   `Ctrl+Option+Esc`, handled inside the callback before forwarding. Other platforms should choose
   an equivalent documented hotkey (for example `Ctrl+Alt+Esc` or `Ctrl+Alt+Q`) and show it in the
   UI via `RELEASE_HOTKEY_LABEL` (see `capture/mod.rs` and `control_card` in `app.rs`; the hotkey
   keycaps are currently rendered literally in the UI, so update them alongside the constant).
7. Never panic in an OS callback. Convert failures into `CaptureEvent::Failed` / `Stopped`.
8. `open_permission_settings()` opens the OS permission UI where one exists; otherwise no-op.

### 1.3 Event translation rules

| Input | Protocol event | Notes |
|---|---|---|
| Key press | `InputEvent::Key { key, pressed: true }` | Map physical key position, not layout character. Modifier keys included. |
| Key release | `InputEvent::Key { key, pressed: false }` | Every press must have a release unless the session ends (then `release_all`). |
| OS auto-repeat | **Do not forward** | Swallow repeats; the server OS auto-repeats a held key. |
| Pointer motion | `InputEvent::MouseMove { dx, dy }` | Relative deltas; positive `dx` right, positive `dy` down. Clamp absurd values (server clamps ±2048). |
| Button edges | `InputEvent::MouseButton { button, pressed }` | `Left`, `Right`, `Middle`, `Back`, `Forward`. |
| Wheel | `InputEvent::Scroll { dx, dy }` | Steps: positive `dy` = up, positive `dx` = right. Discrete wheels send line steps; continuous/trackpad deltas should be accumulated (macOS uses 12 px per step; see `take_scroll_steps`). |
| Unmapped/unsupported keys | Swallow while active, send nothing | Passing them through would leak typing locally during capture. |

Translation should be pure functions where possible and unit-tested without a live hook (see
`key_for_mac_keycode`, `modifier_for_mac_keycode`, and `take_scroll_steps` tests in
`capture/macos.rs`).

### 1.4 Platform notes

**Linux client (controller)**

- **X11:** use XInput2 raw events on the root window and grab the pointer/keyboard
  (`XIGrabDevice`/`XGrabKeyboard`/`XGrabPointer`) so input is delivered exclusively to the capture
  process; translate keysyms/keycodes to `KeyCode` (evdev code + 8 is a common X11 keycode offset;
  prefer scancode→usage tables) and warps the pointer back after relative motion.
- **Wayland:** there is no global capture API. Realistic options are the RemoteDesktop portal
  (`org.freedesktop.portal.RemoteDesktop`, `NotifyKeyboardKeycode` + `NotifyPointerMotionRelative`
  + `NotifyPointerAxis`, input is not suppressed locally) or `libei`/`eis` with compositor support
  (GNOME/Mutter and KDE have varying support). The portal does not let you suppress local input and
  has no release hotkey inside the app; document that clearly or gate capture behind a full-screen
  grab window. This is the hardest platform; expect a design note/ADR before implementation.
- **XWayland-only** users can use the X11 backend if grabbing the XWayland root covers input, which
  it generally does not for native Wayland clients — prefer X11 session or portal/libei.

**Windows client (controller)**

- Use low-level hooks (`SetWindowsHookExW` with `WH_KEYBOARD_LL` and `WH_MOUSE_LL`) on a thread
  with a message pump. Return non-zero from the hook to swallow events. Installed hooks are
  per-desktop; they do not capture input when the secure desktop (UAC prompt, Ctrl+Alt+Del) is
  active, and cannot suppress input directed at higher-integrity processes unless the client runs
  elevated. Document this.
- `KBDLLHOOKSTRUCT` gives a virtual-key code and scan code; prefer the scan code
  (`MapVirtualKeyEx` / `MapVirtualKeyW`) mapped to USB HID usages → `KeyCode`, so the remote layout
  is independent of the local one. Handle `LLKHF_INJECTED` if you later add local echo/filtering.
- `MSLLHOOKSTRUCT` gives absolute cursor coordinates and `mouseData`; compute relative deltas from
  the previous position (or use `Raw Input` for true relative motion), and warp the cursor back to
  its anchor point with `SetCursorPos` after each move so the local pointer does not reach screen
  edges. Handle `LLMHF_INJECTED`; wheel delta is in `mouseData` high word (120 units per notch →
  divide by 120, accumulate remainders for precision wheels).
- `is_ready()` can check hook installation capability or simply return `true`; there is no
  Accessibility-style permission. `open_permission_settings()` is a no-op.
- Session 0 services cannot capture; run in the interactive user session.

---

## 2. Server injection backend

### 2.1 The port

Defined in `crates/server/src/injector/mod.rs`:

```rust
pub trait InputInjector: Send {
    fn apply(&mut self, event: InputEvent) -> io::Result<()>;
    fn release_all(&mut self) -> io::Result<()>;
}
```

`SystemInjector` is selected per target:

```rust
#[cfg(target_os = "linux")]
mod uinput;
#[cfg(target_os = "linux")]
pub use uinput::UinputInjector as SystemInjector;

#[cfg(target_os = "macos")]
mod macos;                        // ← new
#[cfg(target_os = "macos")]
pub use macos::MacInjector as SystemInjector;   // ← new

#[cfg(target_os = "windows")]
mod windows;                      // ← new
#[cfg(target_os = "windows")]
pub use windows::WindowsInjector as SystemInjector; // ← new
```

Requirements for `SystemInjector`:

- `pub fn new() -> std::io::Result<Self>` — creates any devices/permissions up front. Return
  `ErrorKind::Unsupported` with a clear message if a prerequisite is missing (macOS Accessibility,
  Windows restrictions).
- `Send` (stored in `Arc<tokio::sync::Mutex<…>>` across tasks).
- Add OS crates under `[target.'cfg(target_os = "…")'.dependencies]` in
  `crates/server/Cargo.toml`.

Everything else — protocol, `session.rs`, `listener.rs`, status, tray plumbing — is portable and
needs no edits. The non-Linux stub (`injector/unsupported.rs`) already lets the crate build on every
platform; replacing it is the whole job.

### 2.2 Contract

1. `apply()` maps protocol events to OS input and keeps `held_keys`/`held_buttons` state:
   - a press for an already-held key/button is a no-op;
   - a release for a non-held key/button is a no-op;
   - after a successful press/release, update the held set. If emission fails, return the error
     (the session will close and call `release_all()`).
2. `release_all()` releases every key/button in the held sets and clears them. It must be safe to
   call at any time, including when nothing is held, and after partial failures (still attempt
   every release; return the first error). The session calls it on every exit path and the tray can
   call it at any moment.
3. Mapping must be exhaustive over `KeyCode` (use a `match` without a wildcard so new variants
   break the build) and every key must map to a unique platform key (add the uniqueness unit test
   like `every_protocol_key_has_a_unique_linux_keycode`).
4. Clamp or bound numeric values (uinput backend clamps relative moves to ±2048 and scroll to ±24
   per event). Never panic on attacker-controlled values.
5. Key semantics are logical positions: send scan codes/virtual keys, not characters. Modifier
   keys are regular keys in `InputEvent::Key`; the OS combines them with other keys/buttons.
6. Mouse: `Scroll.dy > 0` is wheel up, `Scroll.dx > 0` is right; `MouseMove.dy > 0` is down.
   `MouseButton::Back/Forward` map to the side buttons (Linux `BTN_SIDE`/`BTN_EXTRA`).
7. `new()` should fail cleanly if the platform cannot inject (e.g., macOS without Accessibility
   permission; Windows service in Session 0). Do not return a functional-looking object that can
   never emit.

### 2.3 Platform notes

**macOS server**

- Inject with `CGEventCreateKeyboardEvent` / `CGEventCreateMouseEvent` + `CGEventPost(kCGHIDEventTap or kCGSessionEventTap, event)` (or `CGEventPostToPid` for one app). Requires Accessibility permission for the server process; check `AXIsProcessTrusted()` in `new()` and return a helpful error.
- Key events take macOS virtual keycodes (Carbon `kVK_*`): reverse the table in `client/src/capture/macos.rs` (`KeyCode` → virtual keycode). Modifier keys are sent as `flagsChanged`-style key events with the keycode for left/right modifier; maintain a modifier `CGEventFlags` mask from your held set and apply it to all posted events, because macOS reads modifier state from flags on each event.
- Mouse: create move/drag events with absolute screen coordinates (`CGEventCreateMouseEvent` with `kCGEventMouseMoved` / `kCGEventLeftMouseDragged` etc.). Keep a virtual cursor position + screen bounds; add relative deltas and clamp/wrap to the display. Post button down/up with the matching button (`kCGMouseButtonLeft/Right/Center` for middle; other buttons via `CGEventCreate` mouse event fields or `kCGEventOtherMouseDown/Up` with `kCGMouseEventButtonNumber`).
- Scroll: `CGEventCreateScrollWheelEvent` (line or pixel units, continuous flag via fields) with `kCGScrollEventUnitLine`. Take care that positive `dy` (up) matches the macOS scroll direction convention.
- Multiple displays: convert a global point from a left-top origin across the active display list (CoreGraphics `CGGetActiveDisplayList`) or keep a single primary display as v1.
- This is the mirror image of the client's keycode table; share a test table between both to keep them consistent.

**Windows server**

- Use `SendInput` with arrays of `INPUT` structs:
  - Keyboard: prefer `KEYBDINPUT` with `wVk = 0` and `wScan = <set-1 scan code>` plus `KEYEVENTF_SCANCODE` (and `KEYEVENTF_EXTENDEDKEY` for arrows/Insert/Delete/Home/End/PgUp/PgDn/Right Ctrl/Alt, etc.), because scan codes are layout-independent. Build a `KeyCode` → scan code table (same USB-HID-like table as the client).
  - Mouse move: `MOUSEEVENTF_MOVE` with relative `dx`/`dy` (no `MOUSEEVENTF_ABSOLUTE`), signed values; keep within 32-bit range and clamp.
  - Buttons: `MOUSEEVENTF_LEFTDOWN/UP`, `RIGHTDOWN/UP`, `MIDDLEDOWN/UP`, `XDOWN/UP` with `mouseData = XBUTTON1` (Back) or `XBUTTON2` (Forward).
  - Wheel: `MOUSEEVENTF_WHEEL` with `mouseData = dy * WHEEL_DELTA (120)` (accumulate fractional steps if you later switch `Scroll` to finer units); `MOUSEEVENTF_HWHEEL` with `dx * 120` (positive = right).
- `SendInput` is blocked by UIPI when the foreground window belongs to a higher-integrity process (elevated app, UAC prompt, secure desktop). Note this in docs; Ctrl+Alt+Del can never be synthesized. Running the server elevated allows injecting into elevated windows but does not bypass the secure desktop.
- No special privileges are required to call `SendInput` from an interactive user session.
- Optional refinement: tag your own injected events so a future local client on the same machine can ignore them.

**Linux server** — already implemented (`injector/uinput.rs`). It uses two virtual devices through
`/dev/uinput`; see the README for the udev rule and group setup.

---

## 3. Server tray backend

### 3.1 The surface

`crates/server/src/tray/mod.rs` defines `TrayArgs` and selects `spawn` / `TrayHandle` per target:

```rust
pub struct TrayArgs {
    pub status: StatusHandle,                        // read-only snapshot source
    pub token: String,                               // for "Show shared token"
    pub control_tx: UnboundedSender<ServerControl>,  // Send ReleaseAll etc.
    pub exit_tx: UnboundedSender<()>,                // ask main to shut down
}

pub async fn spawn(args: TrayArgs) -> Result<TrayHandle, String>;
impl TrayHandle { pub async fn shutdown(self); }
```

The callbacks must be non-blocking: mutate tray-local state or send on the unbounded channels.
`main.rs` handles all `Err` results from `spawn` by printing a warning and continuing headless, and
`--headless` skips the tray entirely. Keep that behavior.

### 3.2 What every tray backend should provide

- Icon with tooltip showing status (`Waiting for a controller` / `Controlled by <name> (<peer>)`).
- Menu items:
  - server name / title
  - connection status
  - listen address
  - `Show shared token` toggle (off by default) that reveals the token when checked
  - `Release all held keys and buttons` → `control_tx.send(ServerControl::ReleaseAll)`
  - `Exit keybeam-server` → `exit_tx.send(())`
- Refresh when `StatusHandle::snapshot()` changes (the Linux backend polls every 500 ms and calls
  `handle.update`; event-driven refresh is welcome if the toolkit supports it).
- `shutdown()` hides/removes the icon and stops refresh work.

### 3.3 Platform notes

- **Linux:** implemented with `ksni` (StatusNotifierItem over D-Bus). On stock Ubuntu GNOME, the
  built-in Ubuntu AppIndicator extension provides the host; plain GNOME needs the AppIndicator
  extension installed and enabled. Works on KDE, XFCE, Cinnamon, etc. Menu labels escape `_` as
  `__` because SNI treats single underscores as access-key markers (`escape_menu_label`).
- **macOS:** use `NSStatusItem`/`NSStatusBar` (AppKit) on the main thread with an `NSMenu` (or a
  cross-platform crate such as `tray-icon` + `muda` with an event loop). Keep the AppKit run loop
  requirements in mind when combining with Tokio; a common pattern is to run the tray event loop
  on a dedicated thread or main-thread event loop and bridge through the same unbounded channels.
  The backend is cfg-gated, so adding `tray/macos.rs` does not affect Linux builds.
- **Windows:** notification-area icon with `Shell_NotifyIcon` and a message-only window, or the
  `tray-icon` crate. The app needs a message pump; integrate it with Tokio via a dedicated thread
  and channels.
- For a future shared cross-platform backend in one file, you can add
  `tray/desktop.rs` gated on `not(target_os = "linux")`; the interface is intentionally
  toolkit-agnostic.

---

## 4. Protocol additions

- **New keys:** add variants to the `key_codes!` macro list in `crates/protocol/src/lib.rs`. This
  automatically updates `KeyCode::ALL`. Then:
  - add the macOS keycode mapping in `crates/client/src/capture/macos.rs` (and future capture
    backends),
  - add the mapping in `crates/server/src/injector/uinput.rs` (and future injector backends) —
    exhaustive matches make the compiler point at every place,
  - run tests (uniqueness of server keycodes, `ALL` has no duplicates).
  Enum variant insertion order affects `bincode` indices: append new variants at the end or bump
  `PROTOCOL_VERSION`. Prefer appending.
- **New `InputEvent` variants** (e.g., absolute pointer, high-resolution scroll, text): require
  handling on both client and server, updating `AeadCodec`/message tests, and bumping
  `PROTOCOL_VERSION`. Update `docs/PROTOCOL.md` and the known-answer/round-trip tests in the same
  change.
- **Never add unauthenticated or plaintext post-handshake messages.** Session traffic must go
  through `AeadCodec`.

---

## 5. Checklist for a new backend

1. [ ] Read the port trait and the existing reference backend (`capture/macos.rs`,
       `injector/uinput.rs`, or `tray/linux.rs`).
2. [ ] Implement the trait in a new module under the appropriate `*/<platform>.rs` file.
3. [ ] Add target-gated dependencies in that crate's `Cargo.toml`.
4. [ ] Wire cfg selection in `capture/mod.rs`, `injector/mod.rs`, or `tray/mod.rs`.
5. [ ] If the hotkey text or permission guidance differs, update `RELEASE_HOTKEY_LABEL` /
       `control_card` (client) or error strings (server).
6. [ ] Write pure translation tests (keycode maps, direction conventions, idempotence of held sets).
7. [ ] Build and test on the target OS (`cargo test --workspace`); for the server, run
       `cargo test -p keybeam-server` and a manual session with `--headless` first, then with tray.
8. [ ] Update the status table in `README.md`, `docs/ARCHITECTURE.md` tables if layers changed, and
       add platform notes/limitations (permissions, secure desktop, Wayland restrictions).
9. [ ] Do not touch `controller.rs`, `session.rs`, `listener.rs`, or `protocol` unless the
       abstraction itself is wrong — if you find yourself editing policy code for a platform
       detail, extend the port instead.
