//! macOS implementation of [`CapturePort`] using an active `CGEventTap` at
//! the session level.
//!
//! While the tap is installed every keyboard, mouse-button, mouse-move, and
//! scroll event is consumed (the callback returns `NULL`) so nothing happens
//! locally, and a matching protocol event is sent to the server through the
//! [`CaptureOutput`] port instead.
//!
//! The tap lives on its own thread with its own CFRunLoop. The thread wakes
//! every 50 ms to check the stop flag, and it ends immediately when the user
//! presses Ctrl+Option+Esc (handled before the event is forwarded).

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use keybeam_protocol::{InputEvent, KeyCode, MouseButton};

use super::{CaptureOutput, CapturePort, CaptureSession, RELEASE_HOTKEY_LABEL};
use crate::controller::CaptureEvent;

// ---------------------------------------------------------------------------
// Raw CoreGraphics / CoreFoundation / ApplicationServices bindings
// ---------------------------------------------------------------------------

type CGEventRef = *mut c_void;
type CGEventTapProxy = *mut c_void;
type CFMachPortRef = *mut c_void;
type CFRunLoopSourceRef = *mut c_void;
type CFRunLoopRef = *mut c_void;
type CFStringRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CGEventTapCallBack =
    extern "C" fn(CGEventTapProxy, u32, CGEventRef, *mut c_void) -> CGEventRef;

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGEventTapCreate(
        tap: u32,
        place: u32,
        options: u32,
        events_of_interest: u64,
        callback: CGEventTapCallBack,
        user_info: *mut c_void,
    ) -> CFMachPortRef;
    fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);
    fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
    fn CGEventGetFlags(event: CGEventRef) -> u64;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFMachPortCreateRunLoopSource(
        allocator: CFAllocatorRef,
        port: CFMachPortRef,
        order: isize,
    ) -> CFRunLoopSourceRef;
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFRunLoopRunInMode(mode: CFStringRef, seconds: f64, return_after_source_handled: u8) -> i32;
    fn CFRelease(cf: *const c_void);
    static kCFRunLoopDefaultMode: CFStringRef;
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> bool;
}

// CGEventType values (IOKit hidsystem/event_types.h, NX_* constants).
const EVENT_LEFT_MOUSE_DOWN: u32 = 1;
const EVENT_LEFT_MOUSE_UP: u32 = 2;
const EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
const EVENT_RIGHT_MOUSE_UP: u32 = 4;
const EVENT_MOUSE_MOVED: u32 = 5;
const EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
const EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;
const EVENT_KEY_DOWN: u32 = 10;
const EVENT_KEY_UP: u32 = 11;
const EVENT_FLAGS_CHANGED: u32 = 12;
const EVENT_SCROLL_WHEEL: u32 = 22;
const EVENT_OTHER_MOUSE_DOWN: u32 = 25;
const EVENT_OTHER_MOUSE_UP: u32 = 26;
const EVENT_OTHER_MOUSE_DRAGGED: u32 = 27;
const EVENT_TAP_DISABLED_BY_TIMEOUT: u32 = 0xFFFF_FFFE;
const EVENT_TAP_DISABLED_BY_USER_INPUT: u32 = 0xFFFF_FFFF;

// CGEventField values (CGEventTypes.h).
const FIELD_MOUSE_BUTTON_NUMBER: u32 = 3;
const FIELD_MOUSE_DELTA_X: u32 = 4;
const FIELD_MOUSE_DELTA_Y: u32 = 5;
const FIELD_KEYBOARD_AUTOREPEAT: u32 = 8;
const FIELD_KEYBOARD_KEYCODE: u32 = 9;
const FIELD_SCROLL_DELTA_AXIS1: u32 = 11;
const FIELD_SCROLL_DELTA_AXIS2: u32 = 12;
const FIELD_SCROLL_IS_CONTINUOUS: u32 = 88;
const FIELD_SCROLL_POINT_DELTA_AXIS1: u32 = 96;
const FIELD_SCROLL_POINT_DELTA_AXIS2: u32 = 97;

// CGEventFlags values (CGEventTypes.h / IOLLEvent.h).
const FLAG_ALPHA_SHIFT: u64 = 0x0001_0000;
const FLAG_CONTROL: u64 = 0x0004_0000;
const FLAG_ALTERNATE: u64 = 0x0008_0000;

// CGEventTapLocation / CGEventTapPlacement / CGEventTapOptions.
const SESSION_EVENT_TAP: u32 = 1;
const HEAD_INSERT_EVENT_TAP: u32 = 0;
const EVENT_TAP_OPTION_DEFAULT: u32 = 0;

// Carbon virtual keycodes.
const KEYCODE_ESCAPE: i64 = 53;
const KEYCODE_CAPS_LOCK: i64 = 57;
/// Modifier keycodes 54..=62 are tracked with one bit each.
const FIRST_MODIFIER_KEYCODE: i64 = 54;
const LAST_MODIFIER_KEYCODE: i64 = 62;

/// Event types the tap subscribes to.
const EVENT_MASK: u64 = (1 << EVENT_LEFT_MOUSE_DOWN)
    | (1 << EVENT_LEFT_MOUSE_UP)
    | (1 << EVENT_RIGHT_MOUSE_DOWN)
    | (1 << EVENT_RIGHT_MOUSE_UP)
    | (1 << EVENT_MOUSE_MOVED)
    | (1 << EVENT_LEFT_MOUSE_DRAGGED)
    | (1 << EVENT_RIGHT_MOUSE_DRAGGED)
    | (1 << EVENT_KEY_DOWN)
    | (1 << EVENT_KEY_UP)
    | (1 << EVENT_FLAGS_CHANGED)
    | (1 << EVENT_SCROLL_WHEEL)
    | (1 << EVENT_OTHER_MOUSE_DOWN)
    | (1 << EVENT_OTHER_MOUSE_UP)
    | (1 << EVENT_OTHER_MOUSE_DRAGGED);

/// Continuous (trackpad) scrolling arrives in pixels; this many pixels make one wheel step.
const CONTINUOUS_SCROLL_PIXELS_PER_STEP: f64 = 12.0;
/// Upper bound on steps emitted for one continuous scroll event.
const MAX_CONTINUOUS_STEPS_PER_EVENT: f64 = 20.0;

const PERMISSION_HELP: &str = "Accessibility permission is required to capture and suppress local input. Open System Settings > Privacy & Security > Accessibility, enable the app you launch keybeam-client from (for example Terminal), then try again.";

// ---------------------------------------------------------------------------
// CapturePort implementation
// ---------------------------------------------------------------------------

/// macOS capture backend.
pub struct SystemCapture;

impl SystemCapture {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SystemCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl CapturePort for SystemCapture {
    fn is_ready(&self) -> bool {
        // SAFETY: AXIsProcessTrusted is a simple, thread-safe query.
        unsafe { AXIsProcessTrusted() }
    }

    fn start(&self, output: Arc<dyn CaptureOutput>) -> Result<Box<dyn CaptureSession>, String> {
        if !self.is_ready() {
            return Err(PERMISSION_HELP.into());
        }

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        thread::Builder::new()
            .name("keybeam-capture".into())
            .spawn(move || capture_thread(thread_stop, output))
            .map_err(|e| format!("Could not start the capture thread: {e}"))?;

        // The session handle and the capture thread share the stop flag. Dropping
        // the handle is equivalent to calling stop(), so capture can never be
        // left running without an owner.
        Ok(Box::new(StopFlag { stop }))
    }

    fn open_permission_settings(&self) {
        let _ = std::process::Command::new("open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
            .spawn();
    }
}

struct StopFlag {
    stop: Arc<AtomicBool>,
}

impl CaptureSession for StopFlag {
    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for StopFlag {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// Capture thread and event tap callback
// ---------------------------------------------------------------------------

struct CaptureContext {
    stop: Arc<AtomicBool>,
    output: Arc<dyn CaptureOutput>,
    tap: CFMachPortRef,
    scroll_acc_x: f64,
    scroll_acc_y: f64,
    hotkey_used: bool,
    modifiers: ModifierTracker,
    alpha_shift_on: bool,
}

impl CaptureContext {
    fn send(&mut self, event: InputEvent) {
        self.output.input(event);
    }

    fn request_stop(&mut self, by_hotkey: bool) {
        self.hotkey_used |= by_hotkey;
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn capture_thread(stop: Arc<AtomicBool>, output: Arc<dyn CaptureOutput>) {
    let mut context = Box::new(CaptureContext {
        stop: Arc::clone(&stop),
        output: Arc::clone(&output),
        tap: ptr::null_mut(),
        scroll_acc_x: 0.0,
        scroll_acc_y: 0.0,
        hotkey_used: false,
        modifiers: ModifierTracker::default(),
        alpha_shift_on: false,
    });

    unsafe {
        let tap = CGEventTapCreate(
            SESSION_EVENT_TAP,
            HEAD_INSERT_EVENT_TAP,
            EVENT_TAP_OPTION_DEFAULT,
            EVENT_MASK,
            tap_callback,
            (&mut *context as *mut CaptureContext).cast::<c_void>(),
        );
        if tap.is_null() {
            // Normally this means Accessibility / Input Monitoring permission is missing.
            output.notify(CaptureEvent::Failed {
                reason: "Could not create the input event tap. Make sure the app you launch keybeam-client from is enabled in System Settings > Privacy & Security > Accessibility (and Input Monitoring), then try again."
                    .into(),
            });
            return;
        }
        context.tap = tap;

        let source = CFMachPortCreateRunLoopSource(ptr::null(), tap, 0);
        if source.is_null() {
            CFRelease(tap.cast());
            output.notify(CaptureEvent::Failed {
                reason: "Could not create the event-tap run-loop source.".into(),
            });
            return;
        }

        let run_loop = CFRunLoopGetCurrent();
        CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode);
        CGEventTapEnable(tap, true);
        output.notify(CaptureEvent::Started);

        // Pump the run loop in short slices so the stop flag is noticed promptly.
        while !stop.load(Ordering::SeqCst) {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, 0);
        }

        // Removing the tap before announcing completion guarantees local input is
        // usable again by the time the UI re-enables its controls.
        CGEventTapEnable(tap, false);
        CFRelease(source.cast());
        CFRelease(tap.cast());
    }

    // Everything that was pressed at the moment of stopping must be released on
    // the server before we report completion.
    output.release_all();
    let reason = if context.hotkey_used {
        format!("Stopped with {RELEASE_HOTKEY_LABEL}. Local input is active again.")
    } else {
        "Capture stopped. Local input is active again.".to_string()
    };
    output.notify(CaptureEvent::Stopped { reason });
}

extern "C" fn tap_callback(
    _proxy: CGEventTapProxy,
    event_type: u32,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef {
    if event.is_null() || user_info.is_null() {
        return event;
    }
    // SAFETY: `user_info` points at the boxed CaptureContext owned by the capture
    // thread, which outlives the tap. The callback and the thread's stop loop both
    // run on that same thread, so there is no concurrent access.
    let context = unsafe { &mut *(user_info as *mut CaptureContext) };

    match event_type {
        EVENT_TAP_DISABLED_BY_TIMEOUT | EVENT_TAP_DISABLED_BY_USER_INPUT => {
            // macOS disables slow taps; re-enable so capture keeps working.
            if !context.tap.is_null() {
                unsafe { CGEventTapEnable(context.tap, true) };
            }
            return event;
        }
        _ => {}
    }

    if context.stop.load(Ordering::Relaxed) {
        return ptr::null_mut();
    }

    if handle_event(context, event_type, event) {
        ptr::null_mut()
    } else {
        event
    }
}

/// Translates one event and queues the protocol equivalent.
/// Returns `true` when the event should be swallowed (not delivered locally).
fn handle_event(context: &mut CaptureContext, event_type: u32, event: CGEventRef) -> bool {
    unsafe {
        match event_type {
            EVENT_KEY_DOWN | EVENT_KEY_UP => {
                let pressed = event_type == EVENT_KEY_DOWN;
                let keycode = CGEventGetIntegerValueField(event, FIELD_KEYBOARD_KEYCODE);
                let flags = CGEventGetFlags(event);

                // Emergency release: Ctrl+Option+Esc. Swallow it, never forward it.
                if pressed
                    && keycode == KEYCODE_ESCAPE
                    && (flags & FLAG_CONTROL) != 0
                    && (flags & FLAG_ALTERNATE) != 0
                {
                    context.request_stop(true);
                    return true;
                }

                // Auto-repeat: keep swallowing repeats, but don't forward them.
                // Linux repeats a held key by itself (and duplicate presses would
                // be ignored by the injector anyway).
                if pressed && CGEventGetIntegerValueField(event, FIELD_KEYBOARD_AUTOREPEAT) != 0 {
                    return true;
                }

                if let Some(key) = key_for_mac_keycode(keycode) {
                    context.send(InputEvent::Key { key, pressed });
                }
                true
            }

            EVENT_FLAGS_CHANGED => {
                let keycode = CGEventGetIntegerValueField(event, FIELD_KEYBOARD_KEYCODE);
                let flags = CGEventGetFlags(event);

                if keycode == KEYCODE_CAPS_LOCK {
                    // Caps Lock is a toggle, not a held modifier: tell the server
                    // about each local state change as one press+release tap.
                    if caps_lock_changed(&mut context.alpha_shift_on, flags) {
                        context.send(InputEvent::Key {
                            key: KeyCode::CapsLock,
                            pressed: true,
                        });
                        context.send(InputEvent::Key {
                            key: KeyCode::CapsLock,
                            pressed: false,
                        });
                    }
                } else if let Some((key, pressed)) = context.modifiers.on_flags_changed(keycode) {
                    context.send(InputEvent::Key { key, pressed });
                }
                // Swallow even unmapped modifier changes (Fn, etc.).
                true
            }

            EVENT_LEFT_MOUSE_DOWN | EVENT_LEFT_MOUSE_UP => {
                send_button(
                    context,
                    MouseButton::Left,
                    event_type == EVENT_LEFT_MOUSE_DOWN,
                );
                true
            }
            EVENT_RIGHT_MOUSE_DOWN | EVENT_RIGHT_MOUSE_UP => {
                send_button(
                    context,
                    MouseButton::Right,
                    event_type == EVENT_RIGHT_MOUSE_DOWN,
                );
                true
            }
            EVENT_OTHER_MOUSE_DOWN | EVENT_OTHER_MOUSE_UP => {
                let number = CGEventGetIntegerValueField(event, FIELD_MOUSE_BUTTON_NUMBER);
                let button = match number {
                    2 => MouseButton::Middle,
                    3 => MouseButton::Back,
                    4 => MouseButton::Forward,
                    _ => return true,
                };
                send_button(context, button, event_type == EVENT_OTHER_MOUSE_DOWN);
                true
            }

            EVENT_MOUSE_MOVED
            | EVENT_LEFT_MOUSE_DRAGGED
            | EVENT_RIGHT_MOUSE_DRAGGED
            | EVENT_OTHER_MOUSE_DRAGGED => {
                let dx = clamp_i32(CGEventGetIntegerValueField(event, FIELD_MOUSE_DELTA_X));
                let dy = clamp_i32(CGEventGetIntegerValueField(event, FIELD_MOUSE_DELTA_Y));
                if dx != 0 || dy != 0 {
                    context.send(InputEvent::MouseMove { dx, dy });
                }
                true
            }

            EVENT_SCROLL_WHEEL => {
                let continuous =
                    CGEventGetIntegerValueField(event, FIELD_SCROLL_IS_CONTINUOUS) != 0;
                let (dx, dy) = if continuous {
                    // Trackpads report pixel deltas; accumulate them into wheel steps.
                    let px_y =
                        CGEventGetIntegerValueField(event, FIELD_SCROLL_POINT_DELTA_AXIS1) as f64;
                    let px_x =
                        CGEventGetIntegerValueField(event, FIELD_SCROLL_POINT_DELTA_AXIS2) as f64;
                    (
                        take_scroll_steps(&mut context.scroll_acc_x, px_x),
                        take_scroll_steps(&mut context.scroll_acc_y, px_y),
                    )
                } else {
                    // A classic wheel reports discrete line steps directly.
                    (
                        clamp_i32(CGEventGetIntegerValueField(event, FIELD_SCROLL_DELTA_AXIS2)),
                        clamp_i32(CGEventGetIntegerValueField(event, FIELD_SCROLL_DELTA_AXIS1)),
                    )
                };
                if dx != 0 || dy != 0 {
                    context.send(InputEvent::Scroll { dx, dy });
                }
                true
            }

            _ => false,
        }
    }
}

fn send_button(context: &mut CaptureContext, button: MouseButton, pressed: bool) {
    context.send(InputEvent::MouseButton { button, pressed });
}

/// Converts an accumulated pixel delta into whole wheel steps, keeping the remainder.
fn take_scroll_steps(accumulator: &mut f64, pixels: f64) -> i32 {
    if pixels == 0.0 {
        return 0;
    }
    *accumulator += pixels;
    let mut steps = (*accumulator / CONTINUOUS_SCROLL_PIXELS_PER_STEP).trunc();
    steps = steps.clamp(
        -MAX_CONTINUOUS_STEPS_PER_EVENT,
        MAX_CONTINUOUS_STEPS_PER_EVENT,
    );
    *accumulator -= steps * CONTINUOUS_SCROLL_PIXELS_PER_STEP;
    steps as i32
}

fn clamp_i32(value: i64) -> i32 {
    value.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Modifier keys deliver `flagsChanged` events for both press and release.
///
/// Flags alone cannot distinguish left from right modifiers (both shifts share
/// one flag, and releasing one while the other is held leaves the flag set), so
/// each physical modifier keycode is tracked as a toggle instead. Caps Lock is
/// excluded here because it is a toggle handled by [`caps_lock_changed`].
fn modifier_for_mac_keycode(keycode: i64) -> Option<KeyCode> {
    match keycode {
        56 => Some(KeyCode::ShiftLeft),
        60 => Some(KeyCode::ShiftRight),
        59 => Some(KeyCode::ControlLeft),
        62 => Some(KeyCode::ControlRight),
        58 => Some(KeyCode::AltLeft),
        61 => Some(KeyCode::AltRight),
        55 => Some(KeyCode::MetaLeft),
        54 => Some(KeyCode::MetaRight),
        _ => None,
    }
}

/// Tracks press/release state of the eight modifier keys (54..=62, except 57).
#[derive(Default)]
struct ModifierTracker {
    down_mask: u16,
}

impl ModifierTracker {
    fn on_flags_changed(&mut self, keycode: i64) -> Option<(KeyCode, bool)> {
        if !(FIRST_MODIFIER_KEYCODE..=LAST_MODIFIER_KEYCODE).contains(&keycode) {
            return None;
        }
        let key = modifier_for_mac_keycode(keycode)?;
        let bit = 1u16 << (keycode - FIRST_MODIFIER_KEYCODE);
        let was_down = self.down_mask & bit != 0;
        if was_down {
            self.down_mask &= !bit;
        } else {
            self.down_mask |= bit;
        }
        Some((key, !was_down))
    }
}

/// Returns `true` when the Caps Lock (alpha-shift) flag changed, updating the
/// last known state. Sending one tap per change keeps the remote Caps Lock in
/// step with local toggles.
fn caps_lock_changed(alpha_shift_on: &mut bool, flags: u64) -> bool {
    let now_on = (flags & FLAG_ALPHA_SHIFT) != 0;
    if now_on != *alpha_shift_on {
        *alpha_shift_on = now_on;
        true
    } else {
        false
    }
}

/// Maps macOS virtual keycodes to logical keys.
///
/// The mapping is by key position, so it is independent of the active input
/// source and of Shift / Option / Caps Lock being held.
fn key_for_mac_keycode(keycode: i64) -> Option<KeyCode> {
    use KeyCode::*;
    Some(match keycode {
        0 => A,
        1 => S,
        2 => D,
        3 => F,
        4 => H,
        5 => G,
        6 => Z,
        7 => X,
        8 => C,
        9 => V,
        10 => IntlBackslash, // ISO section key (§ / ±)
        11 => B,
        12 => Q,
        13 => W,
        14 => E,
        15 => R,
        16 => Y,
        17 => T,
        18 => Digit1,
        19 => Digit2,
        20 => Digit3,
        21 => Digit4,
        22 => Digit6,
        23 => Digit5,
        24 => Equal,
        25 => Digit9,
        26 => Digit7,
        27 => Minus,
        28 => Digit8,
        29 => Digit0,
        30 => BracketRight,
        31 => O,
        32 => U,
        33 => BracketLeft,
        34 => I,
        35 => P,
        36 => Enter,
        37 => L,
        38 => J,
        39 => Quote,
        40 => K,
        41 => Semicolon,
        42 => Backslash,
        43 => Comma,
        44 => Slash,
        45 => N,
        46 => M,
        47 => Period,
        48 => Tab,
        49 => Space,
        50 => Backquote,
        51 => Backspace,
        53 => Escape,
        54 => MetaRight,
        55 => MetaLeft,
        56 => ShiftLeft,
        57 => CapsLock,
        58 => AltLeft,
        59 => ControlLeft,
        60 => ShiftRight,
        61 => AltRight,
        62 => ControlRight,
        // 63 is Fn; it has no useful Linux equivalent and is ignored.
        64 => F17,
        65 => NumpadDecimal,
        67 => NumpadMultiply,
        69 => NumpadAdd,
        71 => NumpadClear,
        75 => NumpadDivide,
        76 => NumpadEnter,
        78 => NumpadSubtract,
        79 => F18,
        80 => F19,
        81 => NumpadEqual,
        82 => Numpad0,
        83 => Numpad1,
        84 => Numpad2,
        85 => Numpad3,
        86 => Numpad4,
        87 => Numpad5,
        88 => Numpad6,
        89 => Numpad7,
        91 => Numpad8,
        92 => Numpad9,
        96 => F5,
        97 => F6,
        98 => F7,
        99 => F3,
        100 => F8,
        101 => F9,
        103 => F11,
        105 => F13,
        106 => F16,
        107 => F14,
        109 => F10,
        110 => Menu,
        111 => F12,
        113 => F15,
        114 => Insert, // Help key on extended Apple keyboards
        115 => Home,
        116 => PageUp,
        117 => Delete, // Forward Delete
        118 => F4,
        119 => End,
        120 => F2,
        121 => PageDown,
        122 => F1,
        123 => ArrowLeft,
        124 => ArrowRight,
        125 => ArrowDown,
        126 => ArrowUp,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_letters_and_digits_by_position() {
        assert_eq!(key_for_mac_keycode(0), Some(KeyCode::A));
        assert_eq!(key_for_mac_keycode(12), Some(KeyCode::Q));
        assert_eq!(key_for_mac_keycode(50), Some(KeyCode::Backquote));
        assert_eq!(key_for_mac_keycode(18), Some(KeyCode::Digit1));
        assert_eq!(key_for_mac_keycode(29), Some(KeyCode::Digit0));
        assert_eq!(key_for_mac_keycode(49), Some(KeyCode::Space));
        assert_eq!(key_for_mac_keycode(36), Some(KeyCode::Enter));
        assert_eq!(key_for_mac_keycode(76), Some(KeyCode::NumpadEnter));
    }

    #[test]
    fn maps_modifiers_and_unknown_keys() {
        assert_eq!(modifier_for_mac_keycode(55), Some(KeyCode::MetaLeft));
        assert_eq!(modifier_for_mac_keycode(59), Some(KeyCode::ControlLeft));
        assert_eq!(modifier_for_mac_keycode(57), None); // Caps Lock is flag-driven
        assert_eq!(modifier_for_mac_keycode(63), None);
        assert_eq!(key_for_mac_keycode(63), None);
        assert_eq!(key_for_mac_keycode(250), None);
    }

    #[test]
    fn modifier_tracker_handles_overlapping_left_and_right_keys() {
        let mut tracker = ModifierTracker::default();
        // Both shifts are held at once: one flag cannot describe this, toggles can.
        assert_eq!(
            tracker.on_flags_changed(56),
            Some((KeyCode::ShiftLeft, true))
        );
        assert_eq!(
            tracker.on_flags_changed(60),
            Some((KeyCode::ShiftRight, true))
        );
        // Release right shift while left shift is still held.
        assert_eq!(
            tracker.on_flags_changed(60),
            Some((KeyCode::ShiftRight, false))
        );
        assert_eq!(
            tracker.on_flags_changed(56),
            Some((KeyCode::ShiftLeft, false))
        );
        // Caps Lock and unknown keycodes are not handled by the tracker.
        assert_eq!(tracker.on_flags_changed(57), None);
        assert_eq!(tracker.on_flags_changed(63), None);
    }

    #[test]
    fn caps_lock_reports_one_change_per_toggle() {
        let mut on = false;
        assert!(caps_lock_changed(&mut on, FLAG_ALPHA_SHIFT));
        assert!(on);
        // Repeated events with the same flag state do not create extra toggles.
        assert!(!caps_lock_changed(&mut on, FLAG_ALPHA_SHIFT));
        assert!(caps_lock_changed(&mut on, 0));
        assert!(!on);
        assert!(!caps_lock_changed(&mut on, 0));
    }

    #[test]
    fn continuous_scroll_accumulates_remainders() {
        let mut acc = 0.0;
        // Below one step: nothing yet, remainder kept.
        assert_eq!(take_scroll_steps(&mut acc, 5.0), 0);
        assert_eq!(take_scroll_steps(&mut acc, 4.0), 0);
        // 13 px total -> one step, 1 px carried.
        assert_eq!(take_scroll_steps(&mut acc, 4.0), 1);
        // 1 - 25 = -24 px -> two steps down, nothing carried.
        assert_eq!(take_scroll_steps(&mut acc, -25.0), -2);
        assert_eq!(take_scroll_steps(&mut acc, 0.0), 0);
    }
}
