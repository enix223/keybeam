# Keybeam

**Keyboard & mouse over LAN.**

Keybeam lets one machine control another machine's keyboard and mouse over your local network.
A small iced GUI client captures local input, encrypts it, and streams it to a server that injects
it as real input events. Today the implemented pairing is **macOS client → Ubuntu/Linux server**;
the core is layered and platform-agnostic so macOS/Windows servers and Linux/Windows clients can
be added behind the same interfaces (see [docs/EXTENDING.md](docs/EXTENDING.md)).

## Status

| Component | macOS | Ubuntu / Linux | Windows |
|---|---|---|---|
| **Client** (`keybeam-client`: iced GUI + capture) | Implemented | Planned | Planned |
| **Server** (`keybeam-server`: tray + injection) | Planned | Implemented (uinput + SNI tray) | Planned |

- Server injection uses `/dev/uinput`, so it works on both **Wayland and X11** without a display server dependency.
- Server runs as a **system tray** application (StatusNotifierItem over D-Bus, works on stock Ubuntu GNOME, KDE, XFCE, Cinnamon) or headless with `--headless`.
- Sessions are **authenticated and encrypted** (HMAC-SHA256 challenge-response, ChaCha20-Poly1305 frames, replay/tamper detection).

## Features

- iced GUI client: connect form, live status, event counter, explicit capture/release control.
- True input capture on macOS through an active `CGEventTap`: local keyboard, mouse movement, buttons, and scrolling are swallowed and forwarded instead of acting locally.
- Emergency **release hotkey** `Ctrl+Option+Esc` immediately ends capture and restores local input, even though the mouse is captured.
- Full key coverage by key position: letters, digits, punctuation, F1–F20, modifiers, arrows, navigation, and numeric keypad. `Cmd` maps to Super and `Option` maps to Alt on the server.
- Mouse: relative movement, left/right/middle/back/forward buttons, vertical/horizontal scroll (discrete wheels and continuous trackpads).
- Guaranteed **release-all** on disconnect, timeout, or error so keys never stick down; 2-second heartbeats detect dead links within ~8 seconds.
- Single-controller policy: a second client gets a polite "server busy" denial.
- Tray menu: live status, **Show shared token**, **Release all held keys and buttons**, **Exit**.
- Strong security defaults: a 128-bit random token is generated automatically if none is supplied.

## Repository layout

```text
.
├── Cargo.toml                  workspace
├── Makefile                    convenience targets (`make help`, `make ci`, `make release-client`, …)
├── crates/
│   ├── protocol/               shared wire protocol, framing, crypto (no OS/UI/net deps)
│   ├── client/                 macOS/iced controller app
│   │   └── src/
│   │       ├── controller.rs   application layer: state machine + ports
│   │       ├── transport.rs    infrastructure: TCP transport + handshake/heartbeat
│   │       ├── capture/        port + macOS CGEventTap backend (+ unsupported stub)
│   │       └── app.rs          presentation: iced UI, composition root
│   └── server/                 Linux tray server
│       └── src/
│           ├── session.rs      application layer: handshake + encrypted session loop
│           ├── listener.rs     infrastructure: TCP accept loop, busy gate, status updates
│           ├── injector/       port + uinput backend (+ unsupported stub)
│           ├── tray/           presentation: tray port + ksni Linux backend (+ stub)
│           ├── status.rs       shared status snapshot + control vocabulary
│           └── main.rs         composition root
├── contrib/                    udev rule, systemd user unit, env example
└── docs/                       architecture, protocol, security, extending, development
```

## Quick start

Prerequisites: current stable Rust, a Mac for the client, and an Ubuntu/Linux machine for the server, on the same LAN.
Port **47777/TCP** must be reachable from the Mac to the server (check `ufw`).

### 1. Ubuntu server

```bash
# Build
cargo build --release -p keybeam-server

# One-time: allow your user to create virtual input devices without running as root
echo uinput | sudo tee /etc/modules-load.d/uinput.conf
sudo cp contrib/99-keybeam-uinput.rules /etc/udev/rules.d/
sudo modprobe uinput
sudo udevadm control --reload-rules && sudo udevadm trigger
sudo usermod -aG input "$USER"
# log out and back in so the new group applies
```

Run it from your desktop session:

```bash
./target/release/keybeam-server
```

If you do not pass `--token` (or set `KEYBEAM_TOKEN`), the server prints a random token once at startup:

```text
keybeam-server "my-ubuntu" listening on 0.0.0.0:47777
authentication and encryption: enabled (shared token required)

No --token was supplied, so a random shared token was generated for this run:
    4f0c9b2a7d1e63c8a5b4f2d9e6c1a703
Enter it in the client's "Shared token" field (or set KEYBEAM_TOKEN).

tray icon ready (use its menu to release keys or exit)
```

The tray icon (a keyboard icon) shows:

- `keybeam-server - <name>` (title)
- `Waiting for a controller` / `Controlled by <client> (<ip>:<port>)`
- `Listening on <addr>`
- `Show shared token` (checkbox; reveals the token in the same menu on demand)
- `Release all held keys and buttons` (safety action)
- `Exit keybeam-server`

For SSH or a machine with no desktop session, use `--headless`; stop it with `Ctrl+C`.

> Running as `root` (`sudo`) also works for a quick test, but the udev rule + `input` group is the
> recommended least-privilege setup. See [docs/SECURITY.md](docs/SECURITY.md).

### 2. macOS client

Build on the Mac:

```bash
cargo build --release -p keybeam-client
./target/release/keybeam-client                 # or: cargo run -p keybeam-client
```

Before the first capture:

1. Open **System Settings → Privacy & Security → Accessibility**.
2. Enable the app you launch the client from (for example **Terminal** or **iTerm**). If your macOS
   version asks for **Input Monitoring** as well, enable it there too.
3. If macOS asks you to restart the terminal after granting access, do so. The client's Control
   card shows an **Open Accessibility settings** shortcut while permission is missing.

Using the client:

1. Enter the server address, e.g. `192.168.1.50` (port 47777 is implied) or `192.168.1.50:47777`.
2. Paste the token shown by the server into **Shared token** (masked).
3. Click **Connect**. The status badge turns green and shows `Controlling <server>` plus an event counter.
4. Click **Start control**. Your Mac's keyboard and mouse are now captured and sent to the server;
   the local cursor stops moving.
5. To get local input back, press **`Ctrl+Option+Esc`** on the Mac. Capture ends, everything pressed
   is released on the server, and the tray/menu status returns to idle. You can also switch off
   capture from the app when the mouse is not captured.

Prefer the GUI field or the environment variable `KEYBEAM_TOKEN` for the token; `--token` on the
command line is visible in process listings and shell history.

```bash
KEYBEAM_TOKEN=4f0c9b2a7d1e63c8a5b4f2d9e6c1a703 \
  keybeam-client --server 192.168.1.50
```

## Command-line reference

### `keybeam-client`

| Flag | Environment | Meaning |
|---|---|---|
| `--server <ADDR>` | `KEYBEAM_SERVER` | Server address: `host`, `host:port`, or `[ipv6]:port` (default port 47777). Can also be typed in the GUI. |
| `--token <TOKEN>` | `KEYBEAM_TOKEN` | Shared token. Can also be typed in the GUI. |

### `keybeam-server`

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--bind <IP>` | `KEYBEAM_BIND` | `0.0.0.0` | Listen address. Use a specific LAN IP to reduce exposure. |
| `--port <PORT>` | `KEYBEAM_PORT` | `47777` | TCP port. |
| `--token <TOKEN>` | `KEYBEAM_TOKEN` | generated | Shared secret. Omitted ⇒ 32 hex chars (128 bits) generated and printed once. |
| `--name <NAME>` | `KEYBEAM_NAME` | hostname | Name shown to clients and in the tray tooltip. |
| `--headless` | `KEYBEAM_HEADLESS` | off | Do not create a tray icon; run in the terminal only. |

## Make targets

A `Makefile` wraps the common Cargo commands (see `make help` for the full list):

```bash
make release-client   # target/release/keybeam-client   (run on macOS)
make release-server   # target/release/keybeam-server   (run on Ubuntu/Linux)
make build            # debug build of the workspace for the host
make test             # cargo test --workspace
make check-linux      # type-check the Linux-only server backends from macOS
make lint             # fmt --check + clippy
make ci               # fmt-check + clippy + test + check-linux
make run-client ARGS="--server 192.168.1.50"
make run-server ARGS="--headless"
```

## How it works

```text
Mac (client)                                               Ubuntu (server)
┌──────────────────────────────┐   TCP 47777, encrypted   ┌──────────────────────────────┐
│ CGEventTap (captures+swallows)│ ───────────────────────▶ │ handshake + session loop     │
│   → InputEvent (protocol)     │ ◀──────── Pong ───────── │   → InputInjector (uinput)   │
│ iced GUI ◀─ status/events     │                          │ tray ◀─ status, controls     │
└──────────────────────────────┘                          └──────────────────────────────┘
```

1. The client opens a TCP connection and performs a token-authenticated handshake with fresh nonces.
2. Both sides derive per-session, per-direction ChaCha20-Poly1305 keys; every later frame is encrypted and uses an implicit frame counter, rejecting tampering, replay, reordering, and cross-session reuse.
3. The server creates two virtual devices — `keybeam virtual keyboard` and `keybeam virtual mouse` — via `/dev/uinput`. No display server hooks are needed.
4. When capture is active, the macOS event tap translates keycodes and mouse deltas into protocol events and swallows them locally.
5. On release, disconnect, idle timeout, or error the client sends `ReleaseAll` (and the server always runs its own release-all cleanup), so every held key and button is released.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the layered design and how it maps to SOLID
principles, [docs/PROTOCOL.md](docs/PROTOCOL.md) for the wire format and crypto test vectors, and
[docs/SECURITY.md](docs/SECURITY.md) for the threat model.

## Key mapping (macOS client → Linux server)

Keys are sent as **logical key positions** (USB-HID-like `KeyCode`), not characters, so typing over
the remote uses the server's keyboard layout and respects Shift/AltGr there.

| macOS | Linux server |
|---|---|
| Command (⌘) | Super / Meta |
| Option (⌥) | Alt |
| Control (⌃) | Ctrl |
| Shift | Shift |
| Caps Lock | Caps Lock |
| Return / keypad Enter | Enter / KP Enter |
| Delete (⌫) / Forward Delete (⌦) | Backspace / Delete |
| Help / Insert, Home, End, PgUp/PgDn, arrows | Insert, Home, End, Page Up/Down, arrows |
| F1–F20 | F1–F20 |
| ISO section key (§) | `KEY_102ND` (ISO extra key) |
| Fn | not forwarded (no Linux equivalent) |

- Key auto-repeat is generated by the server OS while a key is held; the client swallows repeated
  key-down events instead of forwarding them.
- Mouse movement is sent as relative deltas, so pointer speed follows the server's pointer settings.
- Scroll: discrete wheels send one event per notch; trackpad/continuous scrolling is accumulated
  (12 px per wheel step) and sent as wheel steps.
- There is no clipboard, file transfer, or audio in this version.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Server exits with "could not create the input backend" | `/dev/uinput` is missing or not writable. Load `uinput`, install the udev rule, add your user to `input`, log out/in. Quick test: `sudo keybeam-server`. |
| No tray icon appears on Ubuntu | GNOME needs the **Ubuntu AppIndicator** extension (enabled by default on Ubuntu; on plain GNOME install `gnome-shell-extension-appindicator`). The server logs a warning and keeps running headless if the tray cannot be created. Check the terminal or run with `--headless`. |
| Client says "Accessibility permission is required" or "Could not create the input event tap" | Enable Accessibility (and Input Monitoring if listed) for the terminal/app launching the client in System Settings → Privacy & Security, then restart that app. |
| "Connection refused" | Server not running, wrong port, or firewall blocks 47777/TCP (`sudo ufw allow from <Mac-IP> to any port 47777 proto tcp`). |
| "Connection timed out" | Wrong IP, different subnet/client isolation on Wi-Fi, or firewall dropping packets. |
| "Authentication failed: the shared token does not match" | Token mismatch (check copy/paste). If the server generated a new token on restart, use the one printed this run. |
| "Another controller is already connected" | Only one client may control the server at a time. Disconnect the other client first; keys are released automatically when it leaves. |
| Capture works but clicks land in the wrong place / too fast | Remote pointer acceleration applies the server's settings to relative deltas. Adjust pointer speed/acceleration on the server. |
| Keys stuck after pulling the network cable | The server times out silent clients after 8 s and releases everything. You can also use the tray's **Release all held keys and buttons**. |
| Client window stays "Connecting..." | The server is unreachable or did not answer within 5 s; check the address and firewall. |

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — layers, module map, state machines, concurrency, SOLID mapping.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — wire format, handshake, crypto formulas and test vectors, messages, limits.
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, protections, limitations, hardening checklist.
- [docs/EXTENDING.md](docs/EXTENDING.md) — adding Windows/Linux/macOS client capture, macOS/Windows server injection, and tray backends.
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) — build/test commands, test strategy, manual end-to-end checklist, debugging.

## Roadmap

- Server injection backends: macOS (`CGEventPost`), Windows (`SendInput`).
- Client capture backends: Linux (X11/XWayland/Wayland), Windows (low-level hooks).
- Tray backends for macOS (`NSStatusItem`) and Windows (notification area) on the shared `tray` port.
- Optional forward-secret key exchange (ephemeral ECDH / Noise) on top of token authentication.
- Clipboard sync and multi-monitor edge switching (out of scope for the current capture model).

## License

MIT — see [LICENSE](LICENSE).
