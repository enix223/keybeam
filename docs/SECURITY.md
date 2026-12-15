# Keybeam Security Notes

Keybeam turns one machine's keyboard and mouse into input for another machine on the LAN. That
deserves real protection: without it, a passive LAN observer could read every keystroke (passwords
included) and any host on the network could take over the target machine. This document states
what is protected, how, and what is explicitly out of scope, plus a hardening checklist.

## 1. Threat model (LAN scope)

| # | Threat | In scope? | Handled by |
|---|---|---|---|
| T1 | Passive eavesdropper on the LAN reads keystrokes / mouse activity | Yes | ChaCha20-Poly1305 encryption of every session frame after `Welcome` |
| T2 | Active attacker modifies, injects, drops, reorders, or replays session frames | Yes (detect + terminate) | AEAD tags, implicit per-direction counters, strict framing, connection close + release-all on any failure |
| T3 | Unauthorized host on the LAN connects and controls the machine | Yes | Shared token required for every connection; HMAC-SHA256 challenge-response over fresh nonces |
| T4 | Attacker replays a captured handshake to authenticate | Yes | Server nonce is fresh per handshake; proof bound to both nonces; failed proof closes the connection |
| T5 | Token brute force online | Mitigated | Auto-generated 128-bit token by default; HMAC verification is constant-time; one handshake attempt per connection |
| T6 | Two controllers fight over one machine | Yes | Busy gate: one active session; extra clients get `Denied` |
| T7 | Client crashes or link dies while keys are held | Yes | Server `IDLE_TIMEOUT` (8 s) + always-on `release_all()` on every session exit; tray "Release all held keys and buttons" |
| T8 | Malformed/large frames cause memory exhaustion or panic | Yes | Header length caps (65 536 plaintext / 65 552 encrypted), header checked before buffering payload, no unchecked indexing, error paths return values |
| T9 | Log injection via client-supplied name | Yes | Server sanitizes names: ASCII graphic/space only, trimmed, ≤ 48 chars, fallback `keybeam-client` |
| T10 | Token leaked through debug output/logs | Mitigated | `SessionKeys` `Debug` is redacted; server prints a token only when it auto-generated it; supplied tokens are never printed; client token field is masked |
| T11 | Attacker with the token decrypts previously recorded sessions | **Not protected** | No forward secrecy (see §4) |
| T12 | Offline dictionary attack on a weak user-chosen token | **Not protected beyond token strength** | Use the auto-generated token or a long random secret (see §4) |
| T13 | Traffic analysis (timing, frame sizes) | **Not protected** | Out of scope for LAN tool |
| T14 | Malicious local process / root on either machine | **Not protected** | Local OS security boundary |

## 2. Protocol security design

Full wire details and test vectors are in [PROTOCOL.md](PROTOCOL.md). Summary:

1. **Authentication before anything else.** After `Hello`/`Challenge`, the client must present
   `proof = HMAC-SHA256(token, "keybeam-auth-v1" || client_nonce || server_nonce)`.
   The server rejects version mismatches before challenging and closes on any failed proof.
   There is no "no auth" mode; every connection requires the token.
2. **Encrypted session.** Both sides derive independent directional keys from the token and both
   nonces (`keybeam-key-c2s-v1`, `keybeam-key-s2c-v1`) and use ChaCha20-Poly1305 with:
   - 96-bit nonce = 4 zero bytes || 64-bit big-endian per-direction frame counter starting at 0;
   - direction-specific associated data (`keybeam-c2s-v1` / `keybeam-s2c-v1`);
   - 128-bit tags over every frame.
   Fresh 128-bit random nonces per handshake make keys unique per session. Counters make replays,
   reordering, and cross-direction substitution fail authentication. A single bad frame ends the
   session and releases all held input.
3. **Small attack surface before authentication.** The server does only bounded framing, version
   check, HMAC verification, and fixed-size handshake replies before keys exist. Unauthenticated
   peers cannot send `Input` events.
4. **Defensive resource limits.** Frame sizes are capped from the header before payload buffering;
   handshake, idle, and write operations have timeouts (5 s / 8 s / 5 s); one active session;
   extra connections receive a denial and are closed.
5. **Fail-safe input state.** `message_loop` always calls `release_all()` before returning, and the
   listener calls it again after the loop as belt-and-braces. The injector tracks held keys/buttons
   and ignores duplicates, so releases cannot desynchronize kernel state. uinput devices are
   destroyed when the process exits, which also releases any held keys in the kernel.

### Cryptographic library choices

| Need | Crate | Notes |
|---|---|---|
| HMAC-SHA256 | `hmac` 0.12 + `sha2` 0.10 (RustCrypto) | `new_from_slice` accepts any token length |
| ChaCha20-Poly1305 | `chacha20poly1305` 0.10 (RustCrypto) | Constant-time implementation, no unsafe code in our usage |
| Randomness | `rand` 0.8 `thread_rng` | ChaCha-based CSPRNG seeded from the OS |

Key material lives in process memory for the session duration and is not explicitly zeroized on
drop. This is documented as a limitation, not a claim of protection against local memory access.

## 3. Token handling

- **Generated by default.** If the server is started without `--token`/`KEYBEAM_TOKEN`, it generates
  16 random bytes and displays them as 32 lowercase hex characters once at startup. This is the
  recommended mode.
- **User-supplied tokens** are trimmed of surrounding whitespace on both ends; empty means "generate
  one" on the server and "not provided" on the client (the client refuses to connect without one).
- **Prefer environment or GUI input over `--token`.** Command-line flags can appear in `ps` output
  and shell history.
  - Client: paste into the masked **Shared token** field or set `KEYBEAM_TOKEN`.
  - Server: set `KEYBEAM_TOKEN` in an environment file with restricted permissions (example in
    `contrib/keybeam-server.env.example`).
- **Tray display is opt-in.** The tray menu has a `Show shared token` checkbox that is unchecked by
  default; only then is the token rendered in the menu. Anything visible in a tray menu is visible
  to someone looking at the screen, so untick it after use.
- **Rotation.** Stop the server (tray → Exit), start it again without a fixed token (new random
  token) or with a new `KEYBEAM_TOKEN`, and update the client. Because traffic is encrypted under
  token-derived keys, rotating after suspected exposure protects future sessions; it does not erase
  recordings already captured (see T11/T12).

## 4. Known limitations (read before exposing beyond a trusted LAN)

1. **No forward secrecy.** Session keys are derived from the long-term token plus public nonces.
   Anyone who records a handshake and later learns the token can recompute the session keys and
   decrypt that recorded session. Fixing this requires an ephemeral key exchange (for example
   X25519 or Noise) mixed into the key derivation; it is listed on the roadmap.
2. **No PAKE against weak tokens.** The handshake sends an HMAC proof in plaintext (the nonce-bound
   proof itself is not the token). An eavesdropper who records the handshake can test guesses for
   the token offline against that proof, as with any non-PAKE challenge-response. The auto-generated
   128-bit token is unaffected; a human-chosen token like `password1` is guessable. Use long random
   tokens.
3. **No traffic confidentiality for metadata.** Frame lengths and timing are visible to a passive
   observer. Not a goal for this tool.
4. **No explicit key zeroization** in memory.
5. **No screen, clipboard, or file data** crosses the protocol; the attack surface is limited to
   keyboard/mouse events and small control messages.
6. **Server must run in the user's session for the tray.** Running with `sudo` or as root for quick
   testing works but is not the recommended deployment; use the udev rule + `input` group (below).
7. **Desktop shell exposure.** On a shared desktop, any user who can interact with the desktop
   session can use the tray menu (show token, release keys, exit) just like they can use the local
   keyboard. Use separate OS user accounts if that matters.

## 5. Hardening checklist

### Server (Ubuntu/Linux)

- [ ] **Least privilege instead of root.**
  ```bash
  echo uinput | sudo tee /etc/modules-load.d/uinput.conf
  sudo cp contrib/99-keybeam-uinput.rules /etc/udev/rules.d/
  sudo modprobe uinput
  sudo udevadm control --reload-rules && sudo udevadm trigger
  sudo usermod -aG input "$USER"     # then log out/in
  ```
  The rule grants group `input` read/write on `/dev/uinput`; it does not grant broader root
  privileges.
- [ ] **Use a long token**, preferably the auto-generated one, supplied through `KEYBEAM_TOKEN`
      (file mode `0600`) rather than `--token`.
- [ ] **Bind narrowly if possible.** `--bind 192.168.1.50` (only the LAN interface) or
      `--bind 127.0.0.1` when tunnelling through SSH.
- [ ] **Firewall the port to the client only.**
  ```bash
  sudo ufw default deny incoming
  sudo ufw allow from 192.168.1.20 to any port 47777 proto tcp
  ```
  (Client address is the Mac; adjust to your LAN.)
- [ ] **Never port-forward 47777 to the internet.** Keybeam is a LAN tool; for remote access,
      tunnel over SSH or a VPN instead: `ssh -L 47777:localhost:47777 user@ubuntu`.
- [ ] **Watch the logs.** Connections, rejections (bad token, busy, protocol mismatch), and
      disconnect reasons are printed to the terminal/journal. Repeated "authentication failed"
      lines indicate someone is guessing or misconfigured.
- [ ] **Rotate the token** if it was pasted into chat, logs, or a shared screen. Restart the server.
- [ ] **Check who is connected** via the tray status or `ss -tnp | grep 47777` (as your user or
      with sudo).
- [ ] **Systemd service hardening (optional).** Run under a dedicated account that is in the
      `input` group (not root) with `NoNewPrivileges=yes` and `PrivateTmp=yes`; avoid broad
      `ProtectHome=yes` / `ProtectSystem=strict` unless you also whitelist the binary path and
      `/dev/uinput`. A tray requires a graphical user session, so a **user unit** is the better fit
      for desktop use; see `contrib/keybeam-server.service` and [DEVELOPMENT.md](DEVELOPMENT.md).

### Client (macOS)

- [ ] Grant **Accessibility** (and Input Monitoring if listed) only to the terminal/app that
      launches `keybeam-client`; revoke it if you stop using the tool.
- [ ] Enter the token in the masked GUI field or `KEYBEAM_TOKEN`, not `--token`.
- [ ] Verify the server's IP/name before connecting (the GUI shows the address and, after
      connecting, the server name).
- [ ] Remember capture swallows local input: **`Ctrl+Option+Esc`** is the emergency release. It is
      handled inside the event tap and is never forwarded to the server.
- [ ] Prefer a wired or trusted LAN; avoid open Wi-Fi networks where other clients could probe
      services (even though they cannot authenticate without the token).

### Incident response

1. Press `Ctrl+Option+Esc` (client) or use the tray's **Release all held keys and buttons** to stop
   input immediately; then disconnect the client or exit the server from the tray.
2. Rotate the token (restart the server / set a new `KEYBEAM_TOKEN`).
3. Review server logs for unexpected connections or authentication failures.
4. If the token may have leaked, treat anything typed on the controlled machine during exposed
   sessions as potentially observed; rotate credentials used there.
