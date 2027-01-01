use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use serde::Serialize;

use crate::admin::{is_admin, restart_as_admin};
use crate::config::load_extensions;
use crate::credentials::{delete_settings, load_api_key, save_api_key};
use crate::paths::gui_log_path;
use crate::scanner::{run_scan, FindingSeverity, ScanEvent, ScanFinding};
use crate::usb::{detect_usb_entries, DriveTracker, UsbEntry};
use crate::virustotal::{ApiErrorKind, ValidationOutcome, VirusTotalClient};

const MAX_TABLE_ROWS: usize = 3000;
const PROGRESS_THROTTLE: Duration = Duration::from_millis(150);
const MONITOR_INTERVAL: Duration = Duration::from_secs(2);

const API_GUIDE: &str = "\
1. Click 'Create VirusTotal Account' and register your own account.
2. Verify your email if requested, then sign in.
3. Open your avatar/profile menu at the top right and select 'API key'.
4. Copy your own API key, not a profile URL or another person's key.
5. Paste it into SafeUSB and click 'Validate API Key'.
6. After validation succeeds, select a drive and click 'Start Scan', or enable
   automatic USB scanning. Alternatively, explicitly select local-only mode.

Your key is confidential and is kept in memory only while SafeUSB is running
unless 'Remember Key' is enabled.
Validation contacts VirusTotal's authenticated user endpoint. File lookups send
SHA-256 hashes of risky-extension files, not file contents. A hash can still
identify a file to VirusTotal. Only use online checks if this is acceptable.

Requests are spaced at least 16 seconds apart, including validation. API limits
may change. A quota or access error stops online requests for that client session.
Fix the problem and validate again to retry. Unknown/no detections does NOT mean safe.
Follow VirusTotal's terms, including Public API restrictions on commercial use.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Online,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Scan,
    Help,
}

struct ScanTask {
    path: PathBuf,
    identity: PathBuf,
    client: Option<Arc<VirusTotalClient>>,
    stop: Arc<AtomicBool>,
}

enum AppEvent {
    Validation {
        revision: u64,
        client: Arc<VirusTotalClient>,
        outcome: ValidationOutcome,
    },
    Drives(Vec<UsbEntry>),
    Scan {
        identity: PathBuf,
        event: ScanEvent,
    },
    OnlineDisabled {
        client: Arc<VirusTotalClient>,
        message: String,
    },
    LogError(String),
    Done {
        identity: PathBuf,
    },
}

#[derive(Serialize)]
struct JsonLogRecord<'a, T: Serialize> {
    time: String,
    event: &'a str,
    directory: &'a str,
    data: &'a T,
}

pub struct SafeUsbApp {
    active_tab: ActiveTab,
    is_admin_mode: bool,
    mode: ScanMode,
    api_key: String,
    show_key: bool,
    remember_key: bool,
    auto_scan: bool,
    selected_path: String,
    key_status: String,
    monitor_status: String,
    scan_status: String,
    notice: String,
    log_path: PathBuf,
    tracker: DriveTracker,
    detected_paths: Vec<PathBuf>,
    jobs: HashMap<PathBuf, Arc<AtomicBool>>,
    clients: HashMap<String, Arc<VirusTotalClient>>,
    validated_client: Option<Arc<VirusTotalClient>>,
    validation_stop: Option<Arc<AtomicBool>>,
    validation_revision: u64,
    validating: bool,
    results: VecDeque<ScanFinding>,
    closed: Arc<AtomicBool>,
    monitor_enabled: Arc<AtomicBool>,
    event_rx: mpsc::Receiver<AppEvent>,
    event_tx: mpsc::Sender<AppEvent>,
    task_tx: mpsc::Sender<ScanTask>,
}

impl SafeUsbApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_modern_style(&cc.egui_ctx);

        let (event_tx, event_rx) = mpsc::channel();
        let (task_tx, task_rx) = mpsc::channel();
        let closed = Arc::new(AtomicBool::new(false));
        let monitor_enabled = Arc::new(AtomicBool::new(true));
        let log_path = gui_log_path();

        spawn_monitor_thread(
            Arc::clone(&closed),
            Arc::clone(&monitor_enabled),
            event_tx.clone(),
            cc.egui_ctx.clone(),
        );
        spawn_worker_thread(
            Arc::clone(&closed),
            task_rx,
            event_tx.clone(),
            log_path.clone(),
            cc.egui_ctx.clone(),
        );

        let saved_key = load_api_key().unwrap_or_default();
        let key_status = if saved_key.is_empty() {
            "Enter your API key and validate it, or select local-only mode.".to_string()
        } else {
            "Saved API key loaded. Validating with VirusTotal...".to_string()
        };

        let mut app = Self {
            active_tab: ActiveTab::Scan,
            is_admin_mode: is_admin(),
            mode: ScanMode::Online,
            api_key: saved_key.clone(),
            show_key: false,
            remember_key: true,
            auto_scan: false,
            selected_path: String::new(),
            key_status,
            monitor_status: "Monitoring external USB storage...".to_string(),
            scan_status: "Select a drive. Do not open untrusted files during a scan.".to_string(),
            notice: String::new(),
            log_path,
            tracker: DriveTracker::default(),
            detected_paths: Vec::new(),
            jobs: HashMap::new(),
            clients: HashMap::new(),
            validated_client: None,
            validation_stop: None,
            validation_revision: 0,
            validating: false,
            results: VecDeque::new(),
            closed,
            monitor_enabled,
            event_rx,
            event_tx,
            task_tx,
        };

        if !saved_key.is_empty() {
            app.validate_key();
        }
        app
    }

    fn is_ready(&self) -> bool {
        self.mode == ScanMode::Local || self.validated_client.is_some()
    }

    fn is_busy(&self) -> bool {
        !self.jobs.is_empty()
    }

    fn on_key_changed(&mut self) {
        self.validation_revision += 1;
        if let Some(stop) = &self.validation_stop {
            stop.store(true, Ordering::Relaxed);
        }
        self.validated_client = None;
        self.validating = false;
        self.auto_scan = false;
        self.key_status = "API key changed. Validate it before starting online scans.".to_string();
    }

    fn on_mode_changed(&mut self) {
        self.validation_revision += 1;
        if let Some(stop) = &self.validation_stop {
            stop.store(true, Ordering::Relaxed);
        }
        self.validating = false;
        self.key_status = match self.mode {
            ScanMode::Local => {
                "Local-only mode: extension heuristics, not antivirus verification.".to_string()
            }
            ScanMode::Online => {
                if self.validated_client.is_some() {
                    "API key validated.".to_string()
                } else {
                    "Validate your API key before scanning.".to_string()
                }
            }
        };
        self.scan_attached_if_enabled();
    }

    fn validate_key(&mut self) {
        if self.validating || self.is_busy() || self.mode != ScanMode::Online {
            return;
        }
        let key = self.api_key.trim().to_string();
        if key.is_empty() {
            return;
        }

        let client = match self.clients.get(&key) {
            Some(existing) if existing.disabled_error().is_none() => Arc::clone(existing),
            _ => {
                let Ok(created) = VirusTotalClient::new(key.clone()) else {
                    self.key_status =
                        "Connection failed: Cannot initialize HTTP client.".to_string();
                    return;
                };
                let arc = Arc::new(created);
                self.clients.insert(key, Arc::clone(&arc));
                arc
            }
        };

        self.validated_client = None;
        self.validating = true;
        self.validation_revision += 1;
        let revision = self.validation_revision;
        let stop = Arc::new(AtomicBool::new(false));
        self.validation_stop = Some(Arc::clone(&stop));
        self.key_status =
            "Validating API key in the background (API pacing may apply)...".to_string();

        let tx = self.event_tx.clone();
        thread::spawn(move || {
            let outcome = client.validate(&stop);
            let _ = tx.send(AppEvent::Validation {
                revision,
                client,
                outcome,
            });
        });
    }

    fn finish_validation(
        &mut self,
        revision: u64,
        client: Arc<VirusTotalClient>,
        outcome: ValidationOutcome,
    ) {
        if revision != self.validation_revision {
            return;
        }
        self.validating = false;
        match outcome {
            ValidationOutcome::Valid => {
                self.validated_client = Some(client);
                self.key_status =
                    "API key validated. Automatic USB scanning is now active.".to_string();
                if self.remember_key {
                    let _ = save_api_key(&self.api_key);
                }
                self.auto_scan = true;
                self.scan_attached_if_enabled();
            }
            ValidationOutcome::Error(err) => {
                self.validated_client = None;
                let label = match err.kind {
                    ApiErrorKind::Auth => "Invalid key or access denied",
                    ApiErrorKind::Quota => "Quota exceeded",
                    ApiErrorKind::Connection => "Connection failed",
                    ApiErrorKind::Cancelled => "Validation cancelled",
                    _ => "Validation failed",
                };
                self.key_status = format!("{label}: {}. You can retry.", err.message);
            }
        }
    }

    fn forget_key(&mut self) {
        let _ = delete_settings();
        self.api_key.clear();
        self.validated_client = None;
        self.auto_scan = false;
        self.key_status = "Saved API key removed. Enter a new key and validate it.".to_string();
    }

    fn toggle_monitor(&mut self) {
        let enabled = !self.monitor_enabled.load(Ordering::Relaxed);
        self.monitor_enabled.store(enabled, Ordering::Relaxed);
        if enabled {
            self.tracker = DriveTracker::default();
            self.monitor_status = "Monitoring external USB storage...".to_string();
        } else {
            self.monitor_status =
                "Monitoring paused. Current scans are not cancelled.".to_string();
        }
    }

    fn scan_attached_if_enabled(&mut self) {
        if !self.auto_scan
            || !self.monitor_enabled.load(Ordering::Relaxed)
            || !self.is_ready()
        {
            return;
        }
        let paths = self.tracker.paths();
        for path in paths {
            self.enqueue(path);
        }
    }

    fn enqueue(&mut self, path: PathBuf) {
        if path.as_os_str().is_empty() || !self.is_ready() {
            return;
        }
        let identity = normalize_identity(&path);
        if self.jobs.contains_key(&identity) {
            return;
        }

        let stop = Arc::new(AtomicBool::new(false));
        self.jobs.insert(identity.clone(), Arc::clone(&stop));
        let client = if self.mode == ScanMode::Online {
            self.validated_client.clone()
        } else {
            None
        };
        let display = path.display().to_string();
        let _ = self.task_tx.send(ScanTask {
            path,
            identity,
            client,
            stop,
        });
        self.scan_status = format!("Queued: {display} ({} scan jobs)", self.jobs.len());
    }

    fn cancel_scans(&mut self) {
        for stop in self.jobs.values() {
            stop.store(true, Ordering::Relaxed);
        }
        self.scan_status =
            "Cancellation requested. An active network request may take up to 10 seconds to finish."
                .to_string();
    }

    fn handle_drives(&mut self, entries: Vec<UsbEntry>) {
        let (added, removed) = self.tracker.update_entries(entries);
        self.detected_paths = self.tracker.paths();

        for path in &removed {
            let id = normalize_identity(path);
            if let Some(stop) = self.jobs.get(&id) {
                stop.store(true, Ordering::Relaxed);
            }
        }

        if self.selected_path.is_empty() {
            if let Some(first) = self.detected_paths.first() {
                self.selected_path = first.to_string_lossy().into_owned();
            }
        } else if removed
            .iter()
            .any(|p| p.to_string_lossy() == self.selected_path)
        {
            self.selected_path = self
                .detected_paths
                .first()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
        }

        if self.detected_paths.is_empty() {
            self.monitor_status = "Connected USB storage: no ready drives detected".to_string();
        } else {
            let joined = self
                .detected_paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(", ");
            self.monitor_status = format!("Connected USB storage: {joined}");
        }

        if self.auto_scan {
            for path in added {
                self.enqueue(path);
            }
        }
    }

    fn drain_events(&mut self) {
        for _ in 0..150 {
            let Ok(event) = self.event_rx.try_recv() else {
                break;
            };
            match event {
                AppEvent::Validation {
                    revision,
                    client,
                    outcome,
                } => self.finish_validation(revision, client, outcome),
                AppEvent::Drives(entries) => {
                    if self.monitor_enabled.load(Ordering::Relaxed) {
                        self.handle_drives(entries);
                    }
                }
                AppEvent::Scan { event, .. } => self.handle_scan_event(event),
                AppEvent::OnlineDisabled { client, message } => {
                    if let Some(current) = &self.validated_client {
                        if Arc::ptr_eq(current, &client) {
                            self.validated_client = None;
                            self.key_status = format!(
                                "{message}. Fix the issue and validate again, or choose local-only mode."
                            );
                        }
                    }
                }
                AppEvent::LogError(msg) => self.notice = msg,
                AppEvent::Done { identity } => {
                    self.jobs.remove(&identity);
                }
            }
        }
    }

    fn handle_scan_event(&mut self, event: ScanEvent) {
        match event {
            ScanEvent::Started(path) => {
                self.scan_status = format!("Scanning: {}", path.display());
            }
            ScanEvent::Progress { path, files } => {
                self.scan_status = format!("{files} files visited - {path}");
            }
            ScanEvent::Lookup(path) => {
                self.scan_status =
                    format!("Waiting for VirusTotal reputation (API pacing applies): {path}");
            }
            ScanEvent::Finding(finding) => {
                self.results.push_back(finding);
                while self.results.len() > MAX_TABLE_ROWS {
                    self.results.pop_front();
                }
            }
            ScanEvent::Warning(msg) => {
                self.notice = format!("Scan incomplete: {msg}");
            }
            ScanEvent::Summary(summary) => {
                let state = if summary.cancelled {
                    "Cancelled"
                } else if summary.incomplete {
                    "Finished (verification incomplete)"
                } else {
                    "Finished"
                };
                self.scan_status = format!(
                    "{state}: {} - {} files, {} risky extensions, {} read errors, {} failed lookups. Not a safety guarantee.",
                    summary.directory,
                    summary.files,
                    summary.flagged,
                    summary.errors,
                    summary.online_errors
                );
            }
        }
    }

    fn render_header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.heading(
                egui::RichText::new("SafeUSB")
                    .size(22.0)
                    .strong()
                    .color(egui::Color32::from_rgb(241, 245, 249)),
            );
            ui.add_space(6.0);
            if self.is_admin_mode {
                ui.label(
                    egui::RichText::new("Administrator")
                        .small()
                        .strong()
                        .color(egui::Color32::from_rgb(74, 222, 128)),
                );
            } else {
                ui.label(
                    egui::RichText::new("Standard User")
                        .small()
                        .color(egui::Color32::from_rgb(251, 191, 36)),
                );
                #[cfg(target_os = "windows")]
                if ui.button("Restart as Administrator").clicked() {
                    if restart_as_admin() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    } else {
                        self.notice = "Could not restart as Administrator. Ensure you accept the Windows UAC prompt.".to_string();
                    }
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .hyperlink_to("github.com/davizofficial", "https://github.com/davizofficial")
                    .clicked()
                {
                    let _ = open::that("https://github.com/davizofficial");
                }
                ui.label(
                    egui::RichText::new("Developed by")
                        .small()
                        .color(egui::Color32::from_rgb(148, 163, 184)),
                );
            });
        });

        let _ = ctx;
        ui.add_space(2.0);
        ui.label(
            egui::RichText::new(
                "Additional USB scanner, not an antivirus or execution blocker. Keep real-time protection enabled.",
            )
            .small()
            .color(egui::Color32::from_rgb(248, 113, 113)),
        );
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.active_tab, ActiveTab::Scan, "Scan");
            ui.selectable_value(&mut self.active_tab, ActiveTab::Help, "API & Security Guide");
        });
        ui.add_space(6.0);
    }

    fn render_scan_tab(&mut self, ui: &mut egui::Ui) {
        let busy = self.is_busy();

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal(|ui| {
                    let prev_mode = self.mode;
                    ui.radio_value(&mut self.mode, ScanMode::Online, "VirusTotal + local checks");
                    ui.radio_value(&mut self.mode, ScanMode::Local, "Local Scan Only");
                    if self.mode != prev_mode {
                        self.on_mode_changed();
                    }
                });

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("API Key:");
                    let entry_enabled = self.mode == ScanMode::Online;
                    ui.add_enabled_ui(entry_enabled, |ui| {
                        let edit = egui::TextEdit::singleline(&mut self.api_key)
                            .password(!self.show_key)
                            .hint_text("Paste VirusTotal API key")
                            .desired_width(260.0);
                        if ui.add(edit).changed() {
                            self.on_key_changed();
                        }
                        ui.checkbox(&mut self.show_key, "Show");

                        let can_validate = !self.api_key.trim().is_empty() && !self.validating;
                        if ui
                            .add_enabled(can_validate, egui::Button::new("Validate API Key"))
                            .clicked()
                        {
                            self.validate_key();
                        }
                        ui.checkbox(&mut self.remember_key, "Remember Key");
                    });

                    if ui
                        .add_enabled(
                            !self.api_key.trim().is_empty(),
                            egui::Button::new("Forget Key"),
                        )
                        .clicked()
                    {
                        self.forget_key();
                    }
                    if ui.button("API Guide").clicked() {
                        self.active_tab = ActiveTab::Help;
                    }
                });
            });

            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(&self.key_status)
                    .small()
                    .color(egui::Color32::from_rgb(203, 213, 225)),
            );
            ui.label(
                egui::RichText::new(
                    "Local checks flag configured risky extensions. Online checks look up those SHA-256 hashes only.",
                )
                .small()
                .color(egui::Color32::from_rgb(148, 163, 184)),
            );
        });

        ui.add_space(8.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label("Drive / folder:");
                egui::ComboBox::from_id_salt("drive_picker")
                    .selected_text(if self.selected_path.is_empty() {
                        "Select detected drive..."
                    } else {
                        &self.selected_path
                    })
                    .width(280.0)
                    .show_ui(ui, |ui| {
                        for path in &self.detected_paths {
                            let text = path.to_string_lossy().into_owned();
                            ui.selectable_value(&mut self.selected_path, text.clone(), text);
                        }
                    });

                if ui.button("Browse").clicked() {
                    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                        self.selected_path = folder.to_string_lossy().into_owned();
                    }
                }

                let can_start =
                    self.is_ready() && !self.selected_path.trim().is_empty() && !busy;
                if ui
                    .add_enabled(can_start, egui::Button::new("Start Scan"))
                    .clicked()
                {
                    self.enqueue(PathBuf::from(&self.selected_path));
                }

                if ui
                    .add_enabled(busy, egui::Button::new("Cancel Scans & Queue"))
                    .clicked()
                {
                    self.cancel_scans();
                }
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let monitor_label = if self.monitor_enabled.load(Ordering::Relaxed) {
                    "Pause Monitoring"
                } else {
                    "Resume Monitoring"
                };
                if ui.button(monitor_label).clicked() {
                    self.toggle_monitor();
                }

                if ui
                    .checkbox(
                        &mut self.auto_scan,
                        "Automatically scan connected USB drives",
                    )
                    .changed()
                {
                    if self.auto_scan && !self.is_ready() {
                        self.auto_scan = false;
                        self.key_status =
                            "Validate an API key or select local-only mode before enabling automatic scanning."
                                .to_string();
                    } else {
                        self.scan_attached_if_enabled();
                    }
                }
            });

            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(&self.monitor_status)
                    .small()
                    .color(egui::Color32::from_rgb(148, 163, 184)),
            );
            ui.label(
                egui::RichText::new(&self.scan_status)
                    .small()
                    .color(egui::Color32::from_rgb(226, 232, 240)),
            );
            if !self.notice.is_empty() {
                ui.label(
                    egui::RichText::new(&self.notice)
                        .small()
                        .color(egui::Color32::from_rgb(248, 113, 113)),
                );
            }
        });

        ui.add_space(8.0);
        self.render_results_table(ui);

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button("Clear Table").clicked() {
                self.results.clear();
            }
            ui.label(
                egui::RichText::new(format!(
                    "Log: {} (Table retains latest {} findings)",
                    self.log_path.display(),
                    MAX_TABLE_ROWS
                ))
                .small()
                .color(egui::Color32::from_rgb(148, 163, 184)),
            );
        });
    }

    fn render_results_table(&self, ui: &mut egui::Ui) {
        let available_height = (ui.available_height() - 40.0).max(160.0);
        card_frame().show(ui, |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .max_scroll_height(available_height)
                .column(Column::initial(360.0).at_least(120.0))
                .column(Column::initial(180.0).at_least(100.0))
                .column(Column::remainder().at_least(150.0))
                .header(24.0, |mut header| {
                    header.col(|ui| {
                        ui.strong("File Path");
                    });
                    header.col(|ui| {
                        ui.strong("Result");
                    });
                    header.col(|ui| {
                        ui.strong("Details");
                    });
                })
                .body(|body| {
                    body.rows(22.0, self.results.len(), |mut row| {
                        let finding = &self.results[row.index()];
                        let color = severity_color(finding.severity);
                        row.col(|ui| {
                            ui.label(egui::RichText::new(&finding.path).color(color));
                        });
                        row.col(|ui| {
                            ui.label(egui::RichText::new(&finding.status).strong().color(color));
                        });
                        row.col(|ui| {
                            ui.label(egui::RichText::new(&finding.detail).color(color));
                        });
                    });
                });
        });
    }

    fn render_help_tab(&self, ui: &mut egui::Ui) {
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                if ui.button("Create VirusTotal Account").clicked() {
                    let _ = open::that("https://www.virustotal.com/gui/join-us");
                }
                if ui.button("Sign In to VirusTotal").clicked() {
                    let _ = open::that("https://www.virustotal.com/gui/sign-in");
                }
                if ui.button("Developer GitHub (davizofficial)").clicked() {
                    let _ = open::that("https://github.com/davizofficial");
                }
            });
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .max_height(320.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut API_GUIDE.to_string())
                            .desired_width(f32::INFINITY)
                            .interactive(false),
                    );
                });

            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(
                    "Before opening files: enable Microsoft Defender real-time protection and turn off AutoPlay. \
                     Reliable execution restrictions require administrator-designed and tested App Control for Business/WDAC \
                     or AppLocker policies. SafeUSB does not install policies, quarantine files, or stop processes. \
                     It does not protect against devices impersonating keyboards (BadUSB). \
                     Monitoring runs only while this application is open; no service or startup task is installed.",
                )
                .small()
                .color(egui::Color32::from_rgb(148, 163, 184)),
            );

            #[cfg(target_os = "windows")]
            {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Open Windows Security").clicked() {
                        let _ = open::that("windowsdefender:");
                    }
                    if ui.button("AutoPlay Settings").clicked() {
                        let _ = open::that("ms-settings:autoplay");
                    }
                });
            }
        });
    }
}

impl eframe::App for SafeUsbApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        egui::CentralPanel::default().show(ctx, |ui| {
            self.render_header(ui, ctx);
            match self.active_tab {
                ActiveTab::Scan => self.render_scan_tab(ui),
                ActiveTab::Help => self.render_help_tab(ui),
            }
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.closed.store(true, Ordering::Relaxed);
        if let Some(stop) = &self.validation_stop {
            stop.store(true, Ordering::Relaxed);
        }
        for stop in self.jobs.values() {
            stop.store(true, Ordering::Relaxed);
        }
        self.api_key.clear();
    }
}

fn apply_modern_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(14.0);

    let mut visuals = egui::Visuals::dark();
    let rounding = egui::Rounding::same(5.0);
    visuals.window_rounding = rounding;
    visuals.panel_fill = egui::Color32::from_rgb(15, 18, 24);
    visuals.extreme_bg_color = egui::Color32::from_rgb(11, 13, 18);
    visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(22, 26, 34);
    visuals.widgets.noninteractive.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(42, 49, 62));
    visuals.widgets.noninteractive.rounding = rounding;
    visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(31, 37, 48);
    visuals.widgets.inactive.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(52, 60, 74));
    visuals.widgets.inactive.rounding = rounding;
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(42, 50, 65);
    visuals.widgets.hovered.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(80, 110, 160));
    visuals.widgets.hovered.rounding = rounding;
    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(37, 99, 235);
    visuals.widgets.active.rounding = rounding;
    visuals.selection.bg_fill = egui::Color32::from_rgb(37, 99, 235);

    style.visuals = visuals;
    ctx.set_style(style);
}

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(egui::Color32::from_rgb(22, 26, 34))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(42, 49, 62)))
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(egui::Margin::same(12.0))
}

fn severity_color(severity: FindingSeverity) -> egui::Color32 {
    match severity {
        FindingSeverity::Malicious => egui::Color32::from_rgb(248, 113, 113),
        FindingSeverity::Suspicious => egui::Color32::from_rgb(251, 146, 60),
        FindingSeverity::Warning => egui::Color32::from_rgb(251, 191, 36),
        FindingSeverity::Clean => egui::Color32::from_rgb(74, 222, 128),
    }
}

fn normalize_identity(path: &Path) -> PathBuf {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(abs.to_string_lossy().to_lowercase())
    }
    #[cfg(not(target_os = "windows"))]
    {
        abs
    }
}

fn spawn_monitor_thread(
    closed: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
    tx: mpsc::Sender<AppEvent>,
    ctx: egui::Context,
) {
    thread::spawn(move || {
        while !closed.load(Ordering::Relaxed) {
            if enabled.load(Ordering::Relaxed) {
                let entries = detect_usb_entries();
                if tx.send(AppEvent::Drives(entries)).is_err() {
                    break;
                }
                ctx.request_repaint();
            }
            thread::sleep(MONITOR_INTERVAL);
        }
    });
}

fn spawn_worker_thread(
    closed: Arc<AtomicBool>,
    rx: mpsc::Receiver<ScanTask>,
    tx: mpsc::Sender<AppEvent>,
    log_path: PathBuf,
    ctx: egui::Context,
) {
    thread::spawn(move || {
        let extensions = load_extensions();
        while !closed.load(Ordering::Relaxed) {
            let Ok(task) = rx.recv_timeout(Duration::from_millis(300)) else {
                continue;
            };
            let directory_str = task.path.to_string_lossy().into_owned();
            let _ = tx.send(AppEvent::Scan {
                identity: task.identity.clone(),
                event: ScanEvent::Started(task.path.clone()),
            });
            ctx.request_repaint();

            let mut last_progress = Instant::now() - PROGRESS_THROTTLE;
            let mut log_failed = false;

            let summary = run_scan(
                &task.path,
                &extensions,
                task.client.as_deref(),
                &task.stop,
                |event| {
                    if let ScanEvent::Progress { .. } = &event {
                        let now = Instant::now();
                        if now.duration_since(last_progress) < PROGRESS_THROTTLE {
                            return;
                        }
                        last_progress = now;
                    }

                    if !log_failed {
                        if let Err(err) = write_event_log(&log_path, &directory_str, &event) {
                            log_failed = true;
                            let _ = tx.send(AppEvent::LogError(err));
                        }
                    }

                    let _ = tx.send(AppEvent::Scan {
                        identity: task.identity.clone(),
                        event,
                    });
                    ctx.request_repaint();
                },
            );

            let summary_event = ScanEvent::Summary(summary);
            if !log_failed {
                if let Err(err) = write_event_log(&log_path, &directory_str, &summary_event) {
                    let _ = tx.send(AppEvent::LogError(err));
                }
            }
            let _ = tx.send(AppEvent::Scan {
                identity: task.identity.clone(),
                event: summary_event,
            });

            if let Some(client) = &task.client {
                if let Some(err) = client.disabled_error() {
                    let _ = tx.send(AppEvent::OnlineDisabled {
                        client: Arc::clone(client),
                        message: err.message,
                    });
                }
            }

            let _ = tx.send(AppEvent::Done {
                identity: task.identity,
            });
            ctx.request_repaint();
        }
    });
}

fn write_event_log(log_path: &Path, directory: &str, event: &ScanEvent) -> Result<(), String> {
    let serialized = match event {
        ScanEvent::Finding(finding) => serialize_log("finding", directory, finding),
        ScanEvent::Summary(summary) => serialize_log("summary", directory, summary),
        ScanEvent::Warning(warning) => serialize_log("warning", directory, warning),
        _ => return Ok(()),
    }?;

    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).map_err(|_| {
            format!(
                "Cannot write scan log to {}. Results remain in the table.",
                log_path.display()
            )
        })?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|_| {
            format!(
                "Cannot write scan log to {}. Results remain in the table.",
                log_path.display()
            )
        })?;

    writeln!(file, "{serialized}").map_err(|_| {
        format!(
            "Cannot write scan log to {}. Results remain in the table.",
            log_path.display()
        )
    })
}

fn serialize_log<T: Serialize>(kind: &str, directory: &str, data: &T) -> Result<String, String> {
    let record = JsonLogRecord {
        time: Utc::now().to_rfc3339(),
        event: kind,
        directory,
        data,
    };
    serde_json::to_string(&record).map_err(|e| e.to_string())
}
