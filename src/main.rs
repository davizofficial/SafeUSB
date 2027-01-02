#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod admin;
mod config;
mod credentials;
mod offline_db;
mod paths;
mod scanner;
mod ui;
mod usb;
mod virustotal;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let title = if admin::is_admin() {
        "SafeUSB [Administrator] - USB Storage Scanner"
    } else {
        "SafeUSB - USB Storage Scanner"
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([960.0, 680.0])
        .with_min_inner_size([780.0, 560.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon/safeusb-256.png")) {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        title,
        options,
        Box::new(|cc| Ok(Box::new(ui::SafeUsbApp::new(cc)))),
    )
}
