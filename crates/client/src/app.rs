//! Presentation layer: the iced application.
//!
//! The UI is deliberately thin. It translates widget interactions into calls on
//! the application-layer [`Controller`] and renders the controller's read-only
//! state. The only infrastructure it touches directly is composition (wiring the
//! TCP transport and the platform capture backend into the controller).

use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use futures::channel::mpsc::{self as futures_mpsc, UnboundedReceiver};
use futures::{Stream, StreamExt};
use iced::theme::Palette;
use iced::widget::{button, column, container, row, scrollable, space, text, text_input};
use iced::{Alignment, Background, Border, Color, Element, Fill, Length, Subscription, Theme};

use crate::capture::{CapturePort, SystemCapture, RELEASE_HOTKEY_LABEL};
use crate::controller::{
    AppEvent, CapturePhase, ConnectionPort, ConnectionState, Controller, Notice, NoticeKind,
};
use crate::transport::TcpTransport;

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------

const fn rgb(hex: u32) -> Color {
    Color::from_rgb8(
        ((hex >> 16) & 0xFF) as u8,
        ((hex >> 8) & 0xFF) as u8,
        (hex & 0xFF) as u8,
    )
}

const BG: Color = rgb(0x0E1117);
const CARD: Color = rgb(0x161B22);
const CARD_BORDER: Color = rgb(0x262D38);
const FIELD_BG: Color = rgb(0x0D1117);
const FIELD_BORDER: Color = rgb(0x30363D);
const TEXT: Color = rgb(0xE6EDF3);
const MUTED: Color = rgb(0x8B949E);
const FAINT: Color = rgb(0x6E7681);

const ACCENT: Color = rgb(0x4C8DFF);
const ACCENT_HOVER: Color = rgb(0x3B7BEB);
const ACCENT_PRESSED: Color = rgb(0x2F66C9);

const SUCCESS: Color = rgb(0x3FB950);
const SUCCESS_BG: Color = rgb(0x122E1B);

const DANGER: Color = rgb(0xF85149);
const DANGER_BG: Color = rgb(0x3A1715);

const WARNING_FG: Color = rgb(0xE3B341);
const WARNING_BG: Color = rgb(0x33270F);

const GREEN_BTN: Color = rgb(0x238636);
const GREEN_BTN_HOVER: Color = rgb(0x2EA043);
const GREEN_BTN_PRESSED: Color = rgb(0x1A6F2C);

const RED_BTN: Color = rgb(0xC93C37);
const RED_BTN_HOVER: Color = rgb(0xDA4A44);
const RED_BTN_PRESSED: Color = rgb(0xA9302B);

const NEUTRAL_BTN: Color = rgb(0x21262D);
const NEUTRAL_BTN_HOVER: Color = rgb(0x30363D);
const NEUTRAL_BTN_PRESSED: Color = rgb(0x191E24);

// ---------------------------------------------------------------------------
// Messages and application state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Message {
    AddressChanged(String),
    TokenChanged(String),
    ToggleConnect,
    ToggleCapture,
    OpenAccessibilitySettings,
    DismissNotice,
    Backend(AppEvent),
}

pub struct App {
    /// Editable connection form fields (only used while disconnected).
    address: String,
    token: String,
    controller: Controller,
    events_rx: Arc<Mutex<Option<UnboundedReceiver<AppEvent>>>>,
}

impl App {
    /// Composition root: builds the infrastructure (TCP transport and the
    /// platform capture backend), injects it into the controller, and starts the
    /// iced event bridge.
    pub fn new(address: String, token: String) -> Self {
        let (events_tx, events_rx) = futures_mpsc::unbounded::<AppEvent>();
        let connection: Arc<dyn ConnectionPort> = Arc::new(TcpTransport::spawn(events_tx.clone()));
        let capture: Arc<dyn CapturePort> = Arc::new(SystemCapture::new());
        let controller = Controller::new(connection, capture, events_tx);

        Self {
            address,
            token,
            controller,
            events_rx: Arc::new(Mutex::new(Some(events_rx))),
        }
    }

    pub fn update(&mut self, message: Message) {
        match message {
            Message::AddressChanged(value) => {
                if matches!(self.controller.connection(), ConnectionState::Disconnected) {
                    self.address = value;
                }
            }
            Message::TokenChanged(value) => {
                if matches!(self.controller.connection(), ConnectionState::Disconnected) {
                    self.token = value;
                }
            }
            Message::ToggleConnect => {
                self.controller
                    .toggle_connection(&self.address, &self.token);
            }
            Message::ToggleCapture => self.controller.toggle_capture(),
            Message::OpenAccessibilitySettings => self.controller.open_capture_permissions(),
            Message::DismissNotice => self.controller.dismiss_notice(),
            Message::Backend(event) => self.controller.handle_event(event),
        }
    }

    pub fn subscription(state: &App) -> Subscription<Message> {
        Subscription::run_with(
            EventsSubscription {
                rx: Arc::clone(&state.events_rx),
            },
            build_event_stream,
        )
        .map(Message::Backend)
    }

    pub fn view(state: &App) -> Element<'_, Message> {
        let mut content = column![header(state), connection_card(state), control_card(state)]
            .spacing(16)
            .width(Fill);

        if let Some(banner) = notice_banner(state) {
            content = content.push(banner);
        }
        content = content.push(footer());

        scrollable(container(content).padding(24).width(Fill))
            .width(Fill)
            .height(Fill)
            .into()
    }
}

// ---------------------------------------------------------------------------
// Backend event subscription
// ---------------------------------------------------------------------------

/// Subscription identity + the one-shot receiver. The receiver is taken by the
/// stream builder the first time iced starts the subscription.
#[derive(Clone)]
struct EventsSubscription {
    rx: Arc<Mutex<Option<UnboundedReceiver<AppEvent>>>>,
}

impl Hash for EventsSubscription {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Constant identity: the subscription lives for the whole app.
        std::any::type_name::<AppEvent>().hash(state);
    }
}

fn build_event_stream(
    subscription: &EventsSubscription,
) -> impl Stream<Item = AppEvent> + Send + 'static {
    let rx = subscription
        .rx
        .lock()
        .ok()
        .and_then(|mut guard| guard.take());
    futures::stream::unfold(rx, |rx| async move {
        let mut rx = rx?;
        let event = rx.next().await?;
        Some((event, Some(rx)))
    })
}

// ---------------------------------------------------------------------------
// Styling helpers
// ---------------------------------------------------------------------------

pub fn app_theme() -> Theme {
    Theme::custom(
        "keybeam",
        Palette {
            background: BG,
            text: TEXT,
            primary: ACCENT,
            success: GREEN_BTN,
            warning: WARNING_FG,
            danger: DANGER,
        },
    )
}

fn card<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding(18)
        .width(Fill)
        .style(|_theme: &Theme| container::Style {
            background: Some(Background::Color(CARD)),
            border: Border {
                color: CARD_BORDER,
                width: 1.0,
                radius: 12.0.into(),
            },
            ..container::Style::default()
        })
        .into()
}

fn text_input_style(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let disabled = matches!(status, text_input::Status::Disabled);
    let border_color = match status {
        text_input::Status::Focused { .. } => ACCENT,
        text_input::Status::Hovered => rgb(0x484F5A),
        text_input::Status::Disabled => rgb(0x21262D),
        text_input::Status::Active => FIELD_BORDER,
    };

    text_input::Style {
        background: Background::Color(FIELD_BG),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 8.0.into(),
        },
        icon: MUTED,
        placeholder: if disabled { rgb(0x484F5A) } else { FAINT },
        value: if disabled { MUTED } else { TEXT },
        selection: Color { a: 0.35, ..ACCENT },
    }
}

fn button_style(
    base: Color,
    hover: Color,
    pressed: Color,
    text_color: Color,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (background, foreground) = match status {
            button::Status::Active => (base, text_color),
            button::Status::Hovered => (hover, text_color),
            button::Status::Pressed => (pressed, text_color),
            button::Status::Disabled => (rgb(0x21262D), rgb(0x5C6470)),
        };
        button::Style {
            background: Some(Background::Color(background)),
            text_color: foreground,
            border: Border {
                radius: 9.0.into(),
                ..Border::default()
            },
            ..button::Style::default()
        }
    }
}

fn primary_button_style(theme: &Theme, status: button::Status) -> button::Style {
    button_style(ACCENT, ACCENT_HOVER, ACCENT_PRESSED, Color::WHITE)(theme, status)
}

fn green_button_style(theme: &Theme, status: button::Status) -> button::Style {
    button_style(GREEN_BTN, GREEN_BTN_HOVER, GREEN_BTN_PRESSED, Color::WHITE)(theme, status)
}

fn red_button_style(theme: &Theme, status: button::Status) -> button::Style {
    button_style(RED_BTN, RED_BTN_HOVER, RED_BTN_PRESSED, Color::WHITE)(theme, status)
}

fn neutral_button_style(theme: &Theme, status: button::Status) -> button::Style {
    button_style(NEUTRAL_BTN, NEUTRAL_BTN_HOVER, NEUTRAL_BTN_PRESSED, TEXT)(theme, status)
}

// ---------------------------------------------------------------------------
// View pieces
// ---------------------------------------------------------------------------

type ButtonStyleFn = fn(&Theme, button::Status) -> button::Style;

/// Label, optional click action, and button style for the connect/disconnect button.
type ConnectSpec = (&'static str, Option<Message>, ButtonStyleFn);

/// Label, optional click action, style, and helper copy for the capture button.
type CaptureSpec = (&'static str, Option<Message>, ButtonStyleFn, String);

fn status_badge(label: &'static str, fg: Color, bg: Color) -> Element<'static, Message> {
    container(text(label).size(11).color(fg))
        .padding([4, 10])
        .style(move |_theme: &Theme| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                radius: 999.0.into(),
                ..Border::default()
            },
            ..container::Style::default()
        })
        .into()
}

fn keycap(label: &'static str) -> Element<'static, Message> {
    container(text(label).size(12).color(TEXT))
        .padding([3, 8])
        .style(|_theme: &Theme| container::Style {
            background: Some(Background::Color(FIELD_BG)),
            border: Border {
                color: FIELD_BORDER,
                width: 1.0,
                radius: 5.0.into(),
            },
            ..container::Style::default()
        })
        .into()
}

fn field_label(label: &'static str) -> Element<'static, Message> {
    container(text(label).size(13).color(MUTED))
        .width(Length::Fixed(112.0))
        .into()
}

fn section_title(label: &'static str) -> Element<'static, Message> {
    text(label).size(12).color(MUTED).into()
}

fn header(state: &App) -> Element<'_, Message> {
    let connection_badge = match state.controller.connection() {
        ConnectionState::Disconnected => status_badge("OFFLINE", MUTED, rgb(0x21262D)),
        ConnectionState::Connecting => status_badge("CONNECTING", WARNING_FG, WARNING_BG),
        ConnectionState::Disconnecting => status_badge("DISCONNECTING", WARNING_FG, WARNING_BG),
        ConnectionState::Connected { .. } => status_badge("CONNECTED", SUCCESS, SUCCESS_BG),
    };

    let mut badges = row![connection_badge].spacing(8).align_y(Alignment::Center);
    if state.controller.capture_phase() == CapturePhase::Active {
        badges = badges.push(status_badge("CAPTURING", ACCENT, rgb(0x14284A)));
    }

    row![
        column![
            text("keybeam").size(26).color(TEXT),
            text("Keyboard & mouse over LAN").size(13).color(MUTED),
        ]
        .spacing(2),
        space::horizontal(),
        badges,
    ]
    .align_y(Alignment::Center)
    .into()
}

fn connection_card(state: &App) -> Element<'_, Message> {
    let connection = state.controller.connection();
    let editable = matches!(connection, ConnectionState::Disconnected);

    let address_input = text_input("192.168.1.50:47777", &state.address)
        .on_input_maybe(editable.then_some(Message::AddressChanged))
        .on_submit_maybe(
            (editable && !state.address.trim().is_empty()).then_some(Message::ToggleConnect),
        )
        .padding([10, 12])
        .size(14)
        .style(text_input_style)
        .width(Fill);

    let token_input = text_input("Shared token shown by keybeam-server", &state.token)
        .on_input_maybe(editable.then_some(Message::TokenChanged))
        .on_submit_maybe(
            (editable && !state.address.trim().is_empty()).then_some(Message::ToggleConnect),
        )
        .secure(true)
        .padding([10, 12])
        .size(14)
        .style(text_input_style)
        .width(Fill);

    let (button_label, button_message, button_style): ConnectSpec = match connection {
        ConnectionState::Disconnected => (
            "Connect",
            (!state.address.trim().is_empty()).then_some(Message::ToggleConnect),
            primary_button_style,
        ),
        ConnectionState::Connecting => ("Connecting...", None, primary_button_style),
        ConnectionState::Connected { .. } => (
            "Disconnect",
            Some(Message::ToggleConnect),
            neutral_button_style,
        ),
        ConnectionState::Disconnecting => ("Disconnecting...", None, primary_button_style),
    };

    let connect_button = button(text(button_label).size(14))
        .on_press_maybe(button_message)
        .style(button_style)
        .padding([10, 16])
        .width(Length::Fixed(148.0));

    let status_line: Element<'_, Message> = match connection {
        ConnectionState::Disconnected => text("Not connected").size(13).color(MUTED).into(),
        ConnectionState::Connecting => text("Connecting to the server...")
            .size(13)
            .color(WARNING_FG)
            .into(),
        ConnectionState::Disconnecting => {
            text("Disconnecting...").size(13).color(WARNING_FG).into()
        }
        ConnectionState::Connected {
            server_name,
            events_sent,
        } => row![
            text(format!("Controlling {server_name}"))
                .size(13)
                .color(SUCCESS),
            text(format!("{events_sent} events sent"))
                .size(13)
                .color(MUTED),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .into(),
    };

    card(
        column![
            section_title("SERVER"),
            row![field_label("Address"), address_input]
                .spacing(12)
                .align_y(Alignment::Center),
            row![field_label("Shared token"), token_input]
                .spacing(12)
                .align_y(Alignment::Center),
            row![status_line, space::horizontal(), connect_button]
                .spacing(12)
                .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
}

fn control_card(state: &App) -> Element<'_, Message> {
    let phase = state.controller.capture_phase();
    let connected = state.controller.connection().is_connected();

    let (label, action, style, description): CaptureSpec = match phase {
        CapturePhase::Idle if connected => (
            "Start control",
            Some(Message::ToggleCapture),
            green_button_style,
            "Capture this Mac's keyboard and mouse and send them to the server. Local input is suppressed until you release control."
                .into(),
        ),
        CapturePhase::Idle => (
            "Start control",
            None,
            green_button_style,
            "Connect to a server first, then start control.".into(),
        ),
        CapturePhase::Starting => (
            "Starting capture...",
            None,
            green_button_style,
            "Waiting for the input event tap.".into(),
        ),
        CapturePhase::Active => (
            "Release control",
            Some(Message::ToggleCapture),
            red_button_style,
            format!(
                "Local input is captured right now. Press {RELEASE_HOTKEY_LABEL} at any time to get it back."
            ),
        ),
        CapturePhase::Stopping => (
            "Releasing...",
            None,
            green_button_style,
            "Restoring local keyboard and mouse.".into(),
        ),
    };

    let capture_button = button(text(label).size(15))
        .on_press_maybe(action)
        .style(style)
        .padding([12, 16])
        .width(Fill);

    let hotkey_row = row![
        text("Release hotkey").size(13).color(MUTED),
        space::horizontal(),
        keycap("Ctrl"),
        text("+").size(13).color(MUTED),
        keycap("Option"),
        text("+").size(13).color(MUTED),
        keycap("Esc"),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    let mut body = column![
        section_title("CONTROL"),
        text(description).size(13).color(MUTED),
        capture_button,
        hotkey_row,
    ]
    .spacing(12);

    // Permission helper. `capture_ready` is a cheap system query, so re-checking
    // on every render lets the row disappear as soon as access is granted.
    if !state.controller.capture_ready() && phase != CapturePhase::Active {
        let open_button = button(text("Open Accessibility settings").size(13))
            .on_press(Message::OpenAccessibilitySettings)
            .style(neutral_button_style)
            .padding([8, 12]);
        body = body.push(
            row![
                text("Accessibility permission is required before control can start.")
                    .size(12)
                    .color(WARNING_FG)
                    .width(Fill),
                open_button,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }

    card(body)
}

fn notice_banner(state: &App) -> Option<Element<'_, Message>> {
    let notice = state.controller.notice()?;
    let (fg, bg, border) = match notice.kind {
        NoticeKind::Info => (rgb(0xA9C4E8), rgb(0x142033), rgb(0x27405E)),
        NoticeKind::Error => (rgb(0xFFB4AC), DANGER_BG, rgb(0x6E2A26)),
    };
    Some(render_notice(notice, fg, bg, border))
}

fn render_notice(notice: &Notice, fg: Color, bg: Color, border: Color) -> Element<'_, Message> {
    let dismiss = button(text("Dismiss").size(12))
        .on_press(Message::DismissNotice)
        .style(button::text)
        .padding([4, 6]);

    container(
        row![text(&notice.text).size(13).color(fg).width(Fill), dismiss,]
            .spacing(10)
            .align_y(Alignment::Center),
    )
    .padding([10, 14])
    .width(Fill)
    .style(move |_theme: &Theme| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 9.0.into(),
        },
        text_color: Some(fg),
        ..container::Style::default()
    })
    .into()
}

fn footer() -> Element<'static, Message> {
    column![
        text("Cmd maps to Super and Option maps to Alt on the server.")
            .size(12)
            .color(MUTED),
        text("Keys and mouse input are encrypted (ChaCha20-Poly1305) and authenticated with the shared token.")
            .size(12)
            .color(FAINT),
    ]
    .spacing(4)
    .width(Fill)
    .into()
}
