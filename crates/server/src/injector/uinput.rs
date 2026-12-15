//! Linux input injection through `/dev/uinput`.
//!
//! Two virtual devices are created once and kept for the lifetime of the server:
//! a keyboard carrying every key the protocol knows, and a mouse carrying the
//! five buttons and relative X/Y/wheel axes. libinput, X11, and Wayland
//! compositors pick them up like any other keyboard and mouse, which is why this
//! works regardless of the desktop session and does not need a display server.

use std::collections::HashSet;
use std::io;

use evdev::uinput::VirtualDevice;
use evdev::{
    AttributeSet, EventType, InputEvent as LinuxInputEvent, KeyCode as LinuxKey, PropType,
    RelativeAxisCode,
};
use keybeam_protocol::{InputEvent, KeyCode, MouseButton};

use super::InputInjector;

/// Largest relative movement accepted in one event (guards against bogus values).
const MAX_REL_STEP: i32 = 2048;
/// Largest scroll step accepted in one event.
const MAX_SCROLL_STEP: i32 = 24;

/// uinput-backed [`InputInjector`].
pub struct UinputInjector {
    keyboard: VirtualDevice,
    mouse: VirtualDevice,
    held_keys: HashSet<KeyCode>,
    held_buttons: HashSet<MouseButton>,
}

impl UinputInjector {
    /// Creates the virtual keyboard and mouse. Fails with an `io::Error` when
    /// `/dev/uinput` is missing or not writable.
    pub fn new() -> io::Result<Self> {
        let mut keys = AttributeSet::<LinuxKey>::new();
        for key in KeyCode::ALL {
            keys.insert(linux_key(*key));
        }
        let keyboard = VirtualDevice::builder()?
            .name("keybeam virtual keyboard")
            .with_keys(&keys)?
            .build()?;

        let buttons = AttributeSet::from_iter([
            LinuxKey::BTN_LEFT,
            LinuxKey::BTN_RIGHT,
            LinuxKey::BTN_MIDDLE,
            LinuxKey::BTN_SIDE,
            LinuxKey::BTN_EXTRA,
        ]);
        let axes = AttributeSet::from_iter([
            RelativeAxisCode::REL_X,
            RelativeAxisCode::REL_Y,
            RelativeAxisCode::REL_WHEEL,
            RelativeAxisCode::REL_HWHEEL,
        ]);
        let properties = AttributeSet::from_iter([PropType::POINTER]);

        let mouse = VirtualDevice::builder()?
            .name("keybeam virtual mouse")
            .with_keys(&buttons)?
            .with_relative_axes(&axes)?
            .with_properties(&properties)?
            .build()?;

        Ok(Self {
            keyboard,
            mouse,
            held_keys: HashSet::new(),
            held_buttons: HashSet::new(),
        })
    }
}

impl InputInjector for UinputInjector {
    fn apply(&mut self, event: InputEvent) -> io::Result<()> {
        match event {
            InputEvent::Key { key, pressed } => {
                let changed = if pressed {
                    self.held_keys.insert(key)
                } else {
                    self.held_keys.remove(&key)
                };
                if changed {
                    let code = linux_key(key);
                    self.keyboard.emit(&[key_event(code, pressed)])?;
                }
            }
            InputEvent::MouseButton { button, pressed } => {
                let changed = if pressed {
                    self.held_buttons.insert(button)
                } else {
                    self.held_buttons.remove(&button)
                };
                if changed {
                    let code = linux_button(button);
                    self.mouse.emit(&[key_event(code, pressed)])?;
                }
            }
            InputEvent::MouseMove { dx, dy } => {
                let dx = dx.clamp(-MAX_REL_STEP, MAX_REL_STEP);
                let dy = dy.clamp(-MAX_REL_STEP, MAX_REL_STEP);
                let mut events = Vec::with_capacity(2);
                if dx != 0 {
                    events.push(relative_event(RelativeAxisCode::REL_X, dx));
                }
                if dy != 0 {
                    events.push(relative_event(RelativeAxisCode::REL_Y, dy));
                }
                if !events.is_empty() {
                    self.mouse.emit(&events)?;
                }
            }
            InputEvent::Scroll { dx, dy } => {
                let dx = dx.clamp(-MAX_SCROLL_STEP, MAX_SCROLL_STEP);
                let dy = dy.clamp(-MAX_SCROLL_STEP, MAX_SCROLL_STEP);
                let mut events = Vec::with_capacity(2);
                if dy != 0 {
                    events.push(relative_event(RelativeAxisCode::REL_WHEEL, dy));
                }
                if dx != 0 {
                    events.push(relative_event(RelativeAxisCode::REL_HWHEEL, dx));
                }
                if !events.is_empty() {
                    self.mouse.emit(&events)?;
                }
            }
        }
        Ok(())
    }

    fn release_all(&mut self) -> io::Result<()> {
        let mut first_error = None;

        for key in self.held_keys.drain() {
            let code = linux_key(key);
            if let Err(e) = self.keyboard.emit(&[key_event(code, false)]) {
                first_error.get_or_insert(e);
            }
        }
        for button in self.held_buttons.drain() {
            let code = linux_button(button);
            if let Err(e) = self.mouse.emit(&[key_event(code, false)]) {
                first_error.get_or_insert(e);
            }
        }

        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

fn key_event(code: LinuxKey, pressed: bool) -> LinuxInputEvent {
    LinuxInputEvent::new_now(EventType::KEY.0, code.code(), if pressed { 1 } else { 0 })
}

fn relative_event(axis: RelativeAxisCode, value: i32) -> LinuxInputEvent {
    LinuxInputEvent::new_now(EventType::RELATIVE.0, axis.0, value)
}

fn linux_button(button: MouseButton) -> LinuxKey {
    match button {
        MouseButton::Left => LinuxKey::BTN_LEFT,
        MouseButton::Right => LinuxKey::BTN_RIGHT,
        MouseButton::Middle => LinuxKey::BTN_MIDDLE,
        MouseButton::Back => LinuxKey::BTN_SIDE,
        MouseButton::Forward => LinuxKey::BTN_EXTRA,
    }
}

/// Exhaustive mapping from protocol keys to Linux evdev key codes.
fn linux_key(key: KeyCode) -> LinuxKey {
    use KeyCode::*;
    match key {
        A => LinuxKey::KEY_A,
        B => LinuxKey::KEY_B,
        C => LinuxKey::KEY_C,
        D => LinuxKey::KEY_D,
        E => LinuxKey::KEY_E,
        F => LinuxKey::KEY_F,
        G => LinuxKey::KEY_G,
        H => LinuxKey::KEY_H,
        I => LinuxKey::KEY_I,
        J => LinuxKey::KEY_J,
        K => LinuxKey::KEY_K,
        L => LinuxKey::KEY_L,
        M => LinuxKey::KEY_M,
        N => LinuxKey::KEY_N,
        O => LinuxKey::KEY_O,
        P => LinuxKey::KEY_P,
        Q => LinuxKey::KEY_Q,
        R => LinuxKey::KEY_R,
        S => LinuxKey::KEY_S,
        T => LinuxKey::KEY_T,
        U => LinuxKey::KEY_U,
        V => LinuxKey::KEY_V,
        W => LinuxKey::KEY_W,
        X => LinuxKey::KEY_X,
        Y => LinuxKey::KEY_Y,
        Z => LinuxKey::KEY_Z,

        Digit0 => LinuxKey::KEY_0,
        Digit1 => LinuxKey::KEY_1,
        Digit2 => LinuxKey::KEY_2,
        Digit3 => LinuxKey::KEY_3,
        Digit4 => LinuxKey::KEY_4,
        Digit5 => LinuxKey::KEY_5,
        Digit6 => LinuxKey::KEY_6,
        Digit7 => LinuxKey::KEY_7,
        Digit8 => LinuxKey::KEY_8,
        Digit9 => LinuxKey::KEY_9,

        F1 => LinuxKey::KEY_F1,
        F2 => LinuxKey::KEY_F2,
        F3 => LinuxKey::KEY_F3,
        F4 => LinuxKey::KEY_F4,
        F5 => LinuxKey::KEY_F5,
        F6 => LinuxKey::KEY_F6,
        F7 => LinuxKey::KEY_F7,
        F8 => LinuxKey::KEY_F8,
        F9 => LinuxKey::KEY_F9,
        F10 => LinuxKey::KEY_F10,
        F11 => LinuxKey::KEY_F11,
        F12 => LinuxKey::KEY_F12,
        F13 => LinuxKey::KEY_F13,
        F14 => LinuxKey::KEY_F14,
        F15 => LinuxKey::KEY_F15,
        F16 => LinuxKey::KEY_F16,
        F17 => LinuxKey::KEY_F17,
        F18 => LinuxKey::KEY_F18,
        F19 => LinuxKey::KEY_F19,
        F20 => LinuxKey::KEY_F20,

        Escape => LinuxKey::KEY_ESC,
        Enter => LinuxKey::KEY_ENTER,
        Tab => LinuxKey::KEY_TAB,
        Space => LinuxKey::KEY_SPACE,
        Backspace => LinuxKey::KEY_BACKSPACE,
        Delete => LinuxKey::KEY_DELETE,
        Insert => LinuxKey::KEY_INSERT,
        Home => LinuxKey::KEY_HOME,
        End => LinuxKey::KEY_END,
        PageUp => LinuxKey::KEY_PAGEUP,
        PageDown => LinuxKey::KEY_PAGEDOWN,
        ArrowUp => LinuxKey::KEY_UP,
        ArrowDown => LinuxKey::KEY_DOWN,
        ArrowLeft => LinuxKey::KEY_LEFT,
        ArrowRight => LinuxKey::KEY_RIGHT,

        Minus => LinuxKey::KEY_MINUS,
        Equal => LinuxKey::KEY_EQUAL,
        BracketLeft => LinuxKey::KEY_LEFTBRACE,
        BracketRight => LinuxKey::KEY_RIGHTBRACE,
        Backslash => LinuxKey::KEY_BACKSLASH,
        Semicolon => LinuxKey::KEY_SEMICOLON,
        Quote => LinuxKey::KEY_APOSTROPHE,
        Backquote => LinuxKey::KEY_GRAVE,
        Comma => LinuxKey::KEY_COMMA,
        Period => LinuxKey::KEY_DOT,
        Slash => LinuxKey::KEY_SLASH,
        IntlBackslash => LinuxKey::KEY_102ND,

        ControlLeft => LinuxKey::KEY_LEFTCTRL,
        ControlRight => LinuxKey::KEY_RIGHTCTRL,
        ShiftLeft => LinuxKey::KEY_LEFTSHIFT,
        ShiftRight => LinuxKey::KEY_RIGHTSHIFT,
        AltLeft => LinuxKey::KEY_LEFTALT,
        AltRight => LinuxKey::KEY_RIGHTALT,
        MetaLeft => LinuxKey::KEY_LEFTMETA,
        MetaRight => LinuxKey::KEY_RIGHTMETA,

        CapsLock => LinuxKey::KEY_CAPSLOCK,
        NumLock => LinuxKey::KEY_NUMLOCK,
        ScrollLock => LinuxKey::KEY_SCROLLLOCK,
        PrintScreen => LinuxKey::KEY_SYSRQ,
        Pause => LinuxKey::KEY_PAUSE,
        Menu => LinuxKey::KEY_COMPOSE,

        Numpad0 => LinuxKey::KEY_KP0,
        Numpad1 => LinuxKey::KEY_KP1,
        Numpad2 => LinuxKey::KEY_KP2,
        Numpad3 => LinuxKey::KEY_KP3,
        Numpad4 => LinuxKey::KEY_KP4,
        Numpad5 => LinuxKey::KEY_KP5,
        Numpad6 => LinuxKey::KEY_KP6,
        Numpad7 => LinuxKey::KEY_KP7,
        Numpad8 => LinuxKey::KEY_KP8,
        Numpad9 => LinuxKey::KEY_KP9,
        NumpadAdd => LinuxKey::KEY_KPPLUS,
        NumpadSubtract => LinuxKey::KEY_KPMINUS,
        NumpadMultiply => LinuxKey::KEY_KPASTERISK,
        NumpadDivide => LinuxKey::KEY_KPSLASH,
        NumpadDecimal => LinuxKey::KEY_KPDOT,
        NumpadEnter => LinuxKey::KEY_KPENTER,
        NumpadEqual => LinuxKey::KEY_KPEQUAL,
        NumpadClear => LinuxKey::KEY_CLEAR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_protocol_key_has_a_unique_linux_keycode() {
        let mut seen = HashSet::new();
        for key in KeyCode::ALL {
            assert!(
                seen.insert(linux_key(*key).code()),
                "{key:?} maps to a duplicate Linux keycode"
            );
        }
    }

    #[test]
    fn known_keys_map_to_expected_evdev_codes() {
        assert_eq!(linux_key(KeyCode::A).code(), 30);
        assert_eq!(linux_key(KeyCode::Enter).code(), 28);
        assert_eq!(linux_key(KeyCode::MetaLeft).code(), 125);
        assert_eq!(linux_button(MouseButton::Left).code(), 0x110);
        assert_eq!(linux_button(MouseButton::Forward).code(), 0x114);
    }
}
