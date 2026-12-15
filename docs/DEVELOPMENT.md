# Developing Keybeam

Build, test, debug, and verify Keybeam. For architecture and extension guides, see
[ARCHITECTURE.md](ARCHITECTURE.md) and [EXTENDING.md](EXTENDING.md).

## 1. Toolchain and prerequisites

- Rust: current stable via [rustup](https://rustup.rs). Workspace edition is 2021.
- macOS client: Xcode Command Line Tools (for the system frameworks linked by the capture backend:
  `CoreGraphics`, `CoreFoundation`, `ApplicationServices`). No extra crates for capture.
- Ubuntu/Linux server:
  - `evdev` (pure Rust, uses `/dev/uinput` at runtime) and `ksni` (pure Rust D-Bus tray) — no GTK or
    libappindicator development packages are needed to build.
  - Runtime: kernel `uinput` support and a D-Bus session with a StatusNotifierItem host for the tray
    (Ubuntu GNOME ships one via the Ubuntu AppIndicator extension). Without a tray host the server
    falls back to headless with a warning.

The workspace is split so each OS builds only what it needs:

| Crate | Path | Builds anywhere? | Notes |
|---|---|---|---|
| `keybeam-protocol` | `crates/protocol` | Yes | No OS/network/UI deps |
| `keybeam-client` | `crates/client` | Yes | Capture backend is macOS; other platforms use a stub that returns an error when capture starts |
| `keybeam-server` | `crates/server` | Yes | `session`, `listener`, `status` are portable; Linux adds `evdev` + `ksni`; other platforms get stub injector/tray backends (`SystemInjector::new()` returns an explicit error) |

## 2. Common commands

The root `Makefile` provides shortcuts for all of these (`make help` lists them, e.g. `make build`,
`make release-client`, `make release-server`, `make test`, `make lint`, `make check-linux`,
`make ci`, `make clean`). The underlying Cargo commands:

```bash
# Build everything for the host
cargo build --workspace
cargo build --release -p keybeam-client
cargo build --release -p keybeam-server

# Run tests (protocol + client + server session/tray logic all run on macOS and Linux)
cargo test --workspace

# Static checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets

# Type-check the Linux server from macOS (no linker needed for `check`)
rustup target add x86_64-unknown-linux-gnu     # or: make install-linux-target
cargo check -p keybeam-server --target x86_64-unknown-linux-gnu
```

`cargo check` for the Linux target compiles the real Linux backends (`evdev`, `ksni`), which catches
API drift in CI or on a Mac. Producing a runnable Linux binary requires a Linux machine, container,
or cross toolchain with a linker.

## 3. Test inventory

Run `cargo test --workspace`; expect 48 tests on macOS (15 protocol, 22 client, 11 server) and 52
on Linux (the Linux-only server builds add 4: 2 uinput mapping tests and 2 tray helper tests).

| Suite | Count | Covers |
|---|---|---|
| `keybeam-protocol` | 15 | Plaintext framing round-trips/partial feeds/oversize/empty; auth proof; encrypted frames both directions; partial/pipelined encrypted frames; tamper; replay; wrong direction; wrong token/nonces; redacted key debug; known-answer vectors; key list uniqueness. |
| `keybeam-client` (`controller`) | 11 | Empty address/token rejection, connect + stats, connect failure, capture requires connection, capture start failure recovery, narrow capture output adapter, disconnect stops capture and late events, stop-during-start ordering, failure while stopping, restart after release. |
| `keybeam-client` (`capture::macos`) | 5 | macOS keycode mapping, modifier mapping, overlapping left/right modifier tracking, Caps Lock toggle detection, continuous-scroll accumulation. |
| `keybeam-client` (`transport`) | 6 | Address parsing forms/rejections, display-name sanitizing, plus loopback integration tests with a mock peer: full encrypted session (connect, input, release, heartbeat, stats, disconnect), wrong-token denial, mock handshake sanity. |
| `keybeam-server` (`session`) | 9 | Wrong proof denied, correct token key agreement, version mismatch denied, encrypted session + Pong + release on close, idle timeout + release, tampered frame ends session + release, replayed frame ends session, busy rejection, name sanitizing. |
| `keybeam-server` (`listener`) | 1 | Real loopback listener: first controller served, second controller busy-denied, tray-style control `ReleaseAll`, status publish/clear, slot reuse after disconnect. |
| `keybeam-server` (`main`) | 1 | Generated token format/randomness. |
| `keybeam-server` (`tray::linux`) | 2 (Linux only) | Underscore escaping for SNI labels, connection status text. |
| `keybeam-server` (`injector::uinput`) | 2 (Linux only) | Unique evdev mapping for every key, known evdev codes. |

(Counts match the current tree; update this table when tests are added.)

### Test design

- The client controller is tested with fakes implementing `ConnectionPort`, `CapturePort`,
  `CaptureSession`, and `CaptureOutput` (no iced, no threads, no OS APIs).
- The server session is tested with `tokio::io::duplex` and `FakeInjector`, covering the real
  handshake and encrypted framing end-to-end in memory.
- Two loopback integration tests use real TCP on `127.0.0.1:0`: the client transport against a
  mock protocol peer, and the server `accept_loop`/`listener` with a real client, covering busy
  handling, tray control commands, and status updates.
- Crypto is locked by known-answer vectors in `keybeam-protocol` and [PROTOCOL.md](PROTOCOL.md).

## 4. Running locally

### Client only (macOS)

```bash
cargo run -p keybeam-client
# with prefill:
KEYBEAM_TOKEN=<token> cargo run -p keybeam-client -- --server 192.168.1.50
```

The window opens even without a server. Permission checks and the event tap are only exercised when
you start capture (the **Open Accessibility settings** helper appears while permission is missing).

### Server

The server only runs with a real injection backend (Linux today). On Linux:

```bash
cargo run -p keybeam-server -- --headless          # terminal mode for testing via SSH
cargo run -p keybeam-server                         # tray mode in a desktop session
cargo run -p keybeam-server -- --token my-test-token --port 47777 --bind 127.0.0.1
```

On macOS/Windows the server builds and parses arguments, then exits with
`could not create the input backend: no input injection backend has been implemented for this platform yet`.
That is expected until a backend from [EXTENDING.md](EXTENDING.md) is added.

### Automated-ish local check without a Mac

You can exercise the protocol against a real Linux server from another process only with the
protocol crate; the simplest no-hardware check is `cargo test -p keybeam-server`, whose `duplex`
tests run the exact handshake + crypto + session logic.

## 5. Manual end-to-end checklist (two machines)

Run this on real hardware before shipping a change that touches handshake, capture, injection, or UI.
Marked items require the actual OS session.

**Setup**

1. [ ] Ubuntu: install the udev rule and group membership (README §Quick start), then log out/in.
2. [ ] Ubuntu: `cargo build --release -p keybeam-server`, start `./target/release/keybeam-server`.
       Note the printed token (or the `--token` you passed). Confirm the tray icon appears.
3. [ ] Mac: `cargo build --release -p keybeam-client`, grant Accessibility (and Input Monitoring
       if listed) to the terminal app, restart the terminal.
4. [ ] Both machines on the same LAN; port 47777/TCP open from Mac to Ubuntu.
5. [ ] Ubuntu: confirm the virtual devices exist: `libinput list-devices` (look for
       `keybeam virtual keyboard` and `keybeam virtual mouse`).

**Connect and capture**

6. [ ] Mac: start the client, enter Ubuntu's IP and token, click **Connect**.
       Expect: green `CONNECTED` badge, `Controlling <name>`, event counter starting at 0.
       Ubuntu logs `[ip:port] connected: <user>-client`; tray menu shows `Controlled by ...`.
7. [ ] Mac: click **Start control**. Expect the `CAPTURING` badge and red **Release control** button;
       local pointer motion stops.
8. [ ] Type a sentence with Shift, punctuation, and Return in a text editor on Ubuntu. Expect exact
       text, no stuck modifiers; auto-repeat works while holding a key.
9. [ ] Exercise shortcut keys: Cmd+C / Cmd+V (Super on Ubuntu), Cmd+Tab, Cmd+Space, Ctrl+Alt+T,
       Alt+Tab, F11, Home/End/arrows, numpad keys if available.
10. [ ] Mouse: move in all directions, left/right/middle click, drag (left and right drags), side
        Back/Forward buttons in a browser, wheel up/down, horizontal wheel or trackpad two-finger
        scroll, and continuous trackpad scrolling (smooth, no runaway).
11. [ ] Hold a modifier + mouse click (Ctrl+click, Shift+drag selection).
12. [ ] Observe the event counter in the client advancing (~1/s updates).
13. [ ] Press **Ctrl+Option+Esc** on the Mac. Expect: local input returns immediately; the client
        shows the "Stopped with Ctrl+Option+Esc" notice; Ubuntu logs disconnect of the capture state
        (client stays connected); nothing remains pressed. The server tray returns to idle status
        (the connection remains, only capture stopped).
14. [ ] Click **Start control** again and verify capture works a second time.

**Lifecycle and failure paths**

15. [ ] Disconnect from the client while NOT capturing → Ubuntu logs disconnect; tray shows
        `Waiting for a controller`.
16. [ ] While capturing, disconnect via the client (use the hotkey first if mouse is captured) or
        kill the client process (`kill -9`) → within ~8 s Ubuntu logs timeout/close and releases all
        keys; nothing stays stuck. Restart the client and reconnect.
17. [ ] With one client connected, start a second client → second gets "Another controller is
        already connected to this server." The first session is unaffected.
18. [ ] Wrong token → client shows "Authentication failed: the shared token does not match.";
        Ubuntu logs rejection; no input is accepted.
19. [ ] Server tray → **Release all held keys and buttons** while a key is logically held (e.g.,
        during auto-repeat) → keys release, typing continues to work afterwards.
20. [ ] Server tray → **Show shared token** reveals the token; untick hides it.
21. [ ] Server tray → **Exit keybeam-server** → tray disappears, terminal prints exit message,
        process ends, listeners close.
22. [ ] Restart server without `--token` → new random token printed; old token is rejected.
23. [ ] Headless mode: `keybeam-server --headless` prints `mode: headless`, no tray warning; Ctrl+C
        exits cleanly.

**Security spot checks**

24. [ ] `sudo tcpdump -i any -A port 47777` while typing: typed characters must not appear in
        plaintext (only encrypted frames and the plaintext Hello/Challenge/Auth/Welcome handshake).
25. [ ] Confirm the token is not shown in terminal logs when supplied via env/flag (only the
        auto-generated case prints it), and the client token field shows dots.

## 6. Debugging tools (Ubuntu server)

```bash
# Is the server listening? Who is connected?
ss -ltnp | grep 47777
ss -tnp | grep 47777

# Inspect the virtual devices and their events while a client is capturing
libinput list-devices | grep -A6 -i keybeam
sudo libinput debug-events --show-keycodes
sudo evtest          # choose "keybeam virtual keyboard" / "keybeam virtual mouse"

# Watch the kernel's view of the devices
sudo dmesg | tail -20          # uinput: "keybeam virtual keyboard" registration messages
ls -l /dev/uinput /dev/input/event*

# Firewall
sudo ufw status verbose
```

macOS client:

- The client logs runtime issues to stderr when launched from a terminal.
- Permission failures appear in the UI banner with guidance (Accessibility / Input Monitoring).
- `log stream --predicate 'process == "keybeam-client"'` can help see system-level denials.
- If capture starts but no events arrive, verify the app that owns Accessibility permission matches
  how you launched the binary (Terminal vs. iTerm vs. a packaged `.app`).

## 7. Running as a service (Ubuntu)

The tray needs the graphical session, so prefer a **systemd user unit** started at login. Reference
files live in `contrib/`:

```bash
mkdir -p ~/.config/keybeam ~/.config/systemd/user
cp contrib/keybeam-server.env.example ~/.config/keybeam/server.env
chmod 600 ~/.config/keybeam/server.env        # KEYBEAM_TOKEN=... (long random value)
cp contrib/keybeam-server.service ~/.config/systemd/user/keybeam-server.service
# adjust ExecStart path if the binary is not in ~/.cargo/bin
systemctl --user daemon-reload
systemctl --user enable --now keybeam-server.service
journalctl --user -u keybeam-server -f
```

Notes:

- The user running the unit must be in the `input` group (for `/dev/uinput`) and the unit must run
  inside the user's graphical session so the tray (D-Bus session bus) is visible.
- On systems where user services do not see the session bus, run `keybeam-server --headless` under
  a system unit instead (no tray; use the CLI/terminal for status).
- The unit file includes basic hardening; review it before deploying.

## 8. Conventions

- **Respect the layer rule.** Presentation may call application. Application depends only on ports
  (traits) and `keybeam-protocol`. Infrastructure implements ports and may use OS crates. Only
  composition roots (`client/src/app.rs::App::new`, `server/src/main.rs::run`) name concrete types.
- **No panics for user/network/OS errors.** Return `Err`/events; `unwrap` is acceptable only in
  tests or on invariants with a written comment (e.g., HMAC key length).
- **Security changes**: update `docs/PROTOCOL.md` test vectors, bump `PROTOCOL_VERSION` on
  incompatible changes, and note threat-model changes in `docs/SECURITY.md`.
- **New key/event variants**: append (do not reorder) protocol enum variants; make server matches
  exhaustive; update `KeyCode::ALL`-based tests.
- **UI copy**: user-facing error strings should say what happened and what to do next.
- **Tests alongside code**: add a fake-based controller test or a duplex session test when changing
  state machines or protocol behavior.

## 9. Known verification gaps

- The Linux-specific code (`injector/uinput.rs`, `tray/linux.rs`, plus `evdev`/`ksni` crates) is
  cfg-gated and can be type-checked from macOS with the cross target, but it must be run on real
  Ubuntu hardware (GNOME Wayland and X11) via the manual checklist above before being treated as
  production-ready.
- The macOS capture backend is compiled and linked on macOS in this workspace, and its mapping
  logic and thread/lifecycle error paths are reviewed and partially unit-tested; actual CGEventTap
  capture, Accessibility prompts, and hotkey behavior require a live macOS session with the
  permission granted (checklist §5 items 7–16).
- No CI pipeline is configured yet. A sensible matrix:
  `ubuntu-latest` (`cargo test --workspace`, plus xvfb not needed for tests), `macos-latest`
  (`cargo test --workspace`), and `windows-latest` (`cargo check -p keybeam-server` and
  `cargo check -p keybeam-client` once client capture exists there).
