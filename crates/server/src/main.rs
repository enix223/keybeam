//! Composition root for `keybeam-server`.
//!
//! Builds the platform input backend, binds the TCP listener, optionally
//! publishes a system-tray icon, and connects the three through channels.
//! All policy lives in `session`; OS specifics live behind `injector` and `tray`.

// On platforms without an injection/tray backend the stubs leave some shared
// plumbing unused; keep non-Linux checks warning-free without hiding Linux lints.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod injector;
mod listener;
mod session;
mod status;
mod tray;

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use rand::RngCore;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use injector::{InputInjector, SystemInjector};
use session::SessionConfig;
use status::{ServerControl, StatusHandle};
use tray::TrayArgs;

/// Receives keyboard and mouse events from a keybeam client and injects them
/// into this machine. Runs as a system-tray application when a desktop session
/// is available, or headless with `--headless`.
#[derive(Debug, Parser)]
#[command(name = "keybeam-server", version)]
struct Args {
    /// Address to listen on
    #[arg(long, default_value = "0.0.0.0", env = "KEYBEAM_BIND")]
    bind: String,

    /// TCP port to listen on
    #[arg(long, default_value_t = keybeam_protocol::DEFAULT_PORT, env = "KEYBEAM_PORT")]
    port: u16,

    /// Shared secret that clients must know. If omitted, a random token is
    /// generated and printed once at startup. Prefer the KEYBEAM_TOKEN
    /// environment variable over this flag so the token does not appear in
    /// process listings or shell history.
    #[arg(long, env = "KEYBEAM_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// Name shown to clients (defaults to the machine's host name)
    #[arg(long, env = "KEYBEAM_NAME")]
    name: Option<String>,

    /// Do not show a tray icon; run in the terminal only (for SSH sessions or services)
    #[arg(long, env = "KEYBEAM_HEADLESS")]
    headless: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("keybeam-server: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), String> {
    let server_name = args
        .name
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(default_hostname);

    let (token, token_was_generated) = match args
        .token
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
    {
        Some(token) => (token, false),
        None => (generate_token(), true),
    };

    let config = SessionConfig {
        server_name: server_name.clone(),
        token: token.clone(),
    };

    let injector = match SystemInjector::new() {
        Ok(injector) => injector,
        Err(e) => {
            #[cfg(target_os = "linux")]
            {
                return Err(format!(
                    "could not create the input backend: {e}\n  Ensure the uinput module is loaded and /dev/uinput is writable by this user.\n  Quick test: run with sudo. Persistent setup: see README.md (udev rule + input group)."
                ));
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(format!("could not create the input backend: {e}"));
            }
        }
    };
    let injector = Arc::new(Mutex::new(injector));

    let listener = TcpListener::bind((args.bind.as_str(), args.port))
        .await
        .map_err(|e| format!("could not listen on {}:{}: {e}", args.bind, args.port))?;
    let local = listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| format!("{}:{}", args.bind, args.port));

    let status = StatusHandle::new(server_name.clone(), local.clone());
    let (control_tx, control_rx) = tokio::sync::mpsc::unbounded_channel::<ServerControl>();
    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    // Keep one sender alive in this scope so `exit_rx.recv()` never resolves
    // just because the tray is unavailable.
    let _exit_guard = exit_tx.clone();

    println!("keybeam-server \"{server_name}\" listening on {local}");
    println!("authentication and encryption: enabled (shared token required)");
    if token_was_generated {
        println!();
        println!("No --token was supplied, so a random shared token was generated for this run:");
        println!("    {token}");
        println!("Enter it in the client's \"Shared token\" field (or set KEYBEAM_TOKEN).");
        println!();
    }

    let tray: Option<tray::TrayHandle> = if args.headless {
        println!("mode: headless (no tray icon)");
        None
    } else {
        let tray_args = TrayArgs {
            status: status.clone(),
            token: token.clone(),
            control_tx: control_tx.clone(),
            exit_tx: exit_tx.clone(),
        };
        match tray::spawn(tray_args).await {
            Ok(handle) => {
                println!("tray icon ready (use its menu to release keys or exit)");
                Some(handle)
            }
            Err(reason) => {
                eprintln!(
                    "keybeam-server: tray icon unavailable ({reason}); running without a tray."
                );
                eprintln!("             use Ctrl+C in this terminal to stop, or pass --headless to silence this notice.");
                None
            }
        }
    };

    // Drop our tray-side clones so that, once the tray shuts down, its channels
    // report closure. `_exit_guard` still keeps the exit channel open, so
    // `exit_rx.recv()` stays pending until the tray actually sends an exit request.
    drop(control_tx);
    drop(exit_tx);
    println!("waiting for a client...");

    let injector_for_shutdown = Arc::clone(&injector);
    tokio::select! {
        _ = listener::accept_loop(listener, injector, config, status.clone(), control_rx) => {}
        _ = exit_rx.recv() => {
            println!("Exit requested from the tray; shutting down.");
        }
    }

    // Release anything still held before the process ends. (Closing the uinput
    // devices on exit would also release keys in the kernel, but being explicit
    // keeps the ordering deterministic for a connected controller.)
    if let Err(e) = injector_for_shutdown.lock().await.release_all() {
        eprintln!("release-all on shutdown failed: {e}");
    }

    if let Some(tray) = tray {
        tray.shutdown().await;
    }
    Ok(())
}

/// 128-bit random token rendered as 32 lowercase hex characters.
fn generate_token() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        token.push(HEX[(byte >> 4) as usize] as char);
        token.push(HEX[(byte & 0x0f) as usize] as char);
    }
    token
}

fn default_hostname() -> String {
    let from_file = std::fs::read_to_string("/etc/hostname")
        .ok()
        .and_then(|contents| contents.lines().next().map(|line| line.trim().to_string()))
        .filter(|name| !name.is_empty());
    let from_env = || {
        std::env::var("HOSTNAME")
            .ok()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
    };
    from_file
        .or_else(from_env)
        .unwrap_or_else(|| "keybeam-server".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_32_hex_chars_and_vary() {
        let first = generate_token();
        let second = generate_token();
        assert_eq!(first.len(), 32);
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }
}
