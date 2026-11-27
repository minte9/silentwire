//! SilentWire desktop application: shows the computer's network connections, the
//! users and processes behind them, refreshed every 2 seconds. Runs as the logged-in
//! user without elevated privileges (ADR-0001) and never accesses the network.

#![forbid(unsafe_code)]

mod app;
mod frame_stats;
mod view;
mod worker;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("SilentWire")
            .with_inner_size([1150.0, 720.0])
            .with_min_inner_size([640.0, 320.0]),
        ..Default::default()
    };
    eframe::run_native(
        "SilentWire",
        options,
        Box::new(|cc| Ok(Box::new(app::SilentWireApp::new(cc)))),
    )
}
