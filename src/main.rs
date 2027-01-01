#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod admin;
mod config;
mod credentials;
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

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1150.0, 800.0])
            .with_min_inner_size([900.0, 700.0]),
        ..Default::default()
    };

    eframe::run_native(
        title,
        options,
        Box::new(|cc| Ok(Box::new(ui::SafeUsbApp::new(cc)))),
    )
}
