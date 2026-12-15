mod app;
mod capture;
mod controller;
mod transport;

use clap::Parser;

/// iced GUI client: captures this Mac's keyboard and mouse and controls a keybeam server on the LAN.
#[derive(Debug, Parser)]
#[command(name = "keybeam-client", version)]
struct Cli {
    /// Server address: host, host:port, or [ipv6]:port (defaults to the server's port 47777)
    #[arg(long, env = "KEYBEAM_SERVER")]
    server: Option<String>,

    /// Shared token shown by the server (prefer the KEYBEAM_TOKEN environment variable or the GUI field, which keeps it out of shell history and process listings)
    #[arg(long, env = "KEYBEAM_TOKEN", hide_env_values = true)]
    token: Option<String>,
}

fn main() -> iced::Result {
    let cli = Cli::parse();
    let address = cli.server.unwrap_or_default();
    let token = cli.token.unwrap_or_default();

    iced::application(
        move || app::App::new(address.clone(), token.clone()),
        app::App::update,
        app::App::view,
    )
    .title("keybeam")
    .subscription(app::App::subscription)
    .theme(app::app_theme())
    .window(iced::window::Settings {
        size: iced::Size::new(560.0, 720.0),
        resizable: false,
        ..Default::default()
    })
    .centered()
    .run()
}
