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

use crate::config::load_extensions;
use crate::credentials::{delete_settings, load_api_key, save_api_key};
use crate::offline_db::{import_hash_list, OfflineHashDb};
use crate::paths::gui_log_path;
use crate::scanner::{run_scan, FindingSeverity, ScanEvent, ScanFinding};
use crate::usb::{detect_usb_entries, DriveTracker, UsbEntry};
use crate::virustotal::{ApiErrorKind, ValidationOutcome, VirusTotalClient};

const INTER_FONT: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");

const MAX_TABLE_ROWS: usize = 3000;
const PROGRESS_THROTTLE: Duration = Duration::from_millis(150);
const MONITOR_INTERVAL: Duration = Duration::from_secs(2);
const MOTION_DURATION_SECS: f32 = 0.75;

const BG_OFF_WHITE: egui::Color32 = egui::Color32::from_rgb(250, 249, 245);
const SURFACE_WHITE: egui::Color32 = egui::Color32::from_rgb(255, 255, 255);
const SURFACE_GRAY: egui::Color32 = egui::Color32::from_rgb(242, 241, 237);
const BORDER_GRAY: egui::Color32 = egui::Color32::from_rgb(220, 218, 212);
const TEXT_PRIMARY: egui::Color32 = egui::Color32::from_rgb(31, 41, 55);
const TEXT_MUTED: egui::Color32 = egui::Color32::from_rgb(107, 114, 128);
const ACCENT_DARK: egui::Color32 = egui::Color32::from_rgb(45, 52, 64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BadgeTone {
    Safe,
    Warning,
    Danger,
    Neutral,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetupStep {
    ModeAndKey,
    DriveAndScan,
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
    Scan(ScanEvent),
    OnlineDisabled {
        client: Arc<VirusTotalClient>,
        message: String,
    },
    DbImported(Result<usize, String>),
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
    setup_step: SetupStep,
    transition_start: Instant,
    mode: ScanMode,
    api_key: String,
    show_key: bool,
    remember_key: bool,
    auto_scan: bool,
    selected_path: String,
    key_status: String,
    key_tone: BadgeTone,
    monitor_status: String,
    scan_status: String,
    scan_tone: BadgeTone,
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
    offline_db_count: u64,
    importing_db: bool,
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
            "Enter your API key or choose Offline Scan Only.".to_string()
        } else {
            "Checking saved API key...".to_string()
        };

        let mut app = Self {
            active_tab: ActiveTab::Scan,
            setup_step: SetupStep::ModeAndKey,
            transition_start: Instant::now(),
            mode: ScanMode::Online,
            api_key: saved_key.clone(),
            show_key: false,
            remember_key: true,
            auto_scan: false,
            selected_path: String::new(),
            key_status,
            key_tone: if saved_key.is_empty() {
                BadgeTone::Neutral
            } else {
                BadgeTone::Warning
            },
            monitor_status: "Waiting for USB drive...".to_string(),
            scan_status: "Ready to scan.".to_string(),
            scan_tone: BadgeTone::Neutral,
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
            offline_db_count: OfflineHashDb::load().total_count(),
            importing_db: false,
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

    fn set_setup_step(&mut self, step: SetupStep) {
        if self.setup_step != step {
            self.setup_step = step;
            self.transition_start = Instant::now();
        }
    }

    fn set_active_tab(&mut self, tab: ActiveTab) {
        if self.active_tab != tab {
            self.active_tab = tab;
            self.transition_start = Instant::now();
        }
    }

    fn on_key_changed(&mut self) {
        self.validation_revision += 1;
        if let Some(stop) = &self.validation_stop {
            stop.store(true, Ordering::Relaxed);
        }
        self.validated_client = None;
        self.validating = false;
        self.auto_scan = false;
        self.key_status = "API key changed. Click Continue to verify.".to_string();
        self.key_tone = BadgeTone::Warning;
    }

    fn on_mode_changed(&mut self) {
        self.validation_revision += 1;
        if let Some(stop) = &self.validation_stop {
            stop.store(true, Ordering::Relaxed);
        }
        self.validating = false;
        match self.mode {
            ScanMode::Local => {
                self.key_status = "Scans USB files locally without internet.".to_string();
                self.key_tone = BadgeTone::Neutral;
            }
            ScanMode::Online => {
                if self.validated_client.is_some() {
                    self.key_status = "API key ready.".to_string();
                    self.key_tone = BadgeTone::Safe;
                } else {
                    self.key_status = "Enter your VirusTotal API key to continue.".to_string();
                    self.key_tone = BadgeTone::Neutral;
                }
            }
        }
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
        self.key_status = "Checking API key...".to_string();
        self.key_tone = BadgeTone::Neutral;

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
                self.key_status = "API key ready.".to_string();
                self.key_tone = BadgeTone::Safe;
                if self.remember_key {
                    let _ = save_api_key(&self.api_key);
                }
                self.auto_scan = true;
                self.set_setup_step(SetupStep::DriveAndScan);
                self.scan_attached_if_enabled();
            }
            ValidationOutcome::Error(err) => {
                self.validated_client = None;
                let (label, tone) = match err.kind {
                    ApiErrorKind::Auth => ("Invalid API key", BadgeTone::Danger),
                    ApiErrorKind::Quota => ("API limit reached", BadgeTone::Warning),
                    ApiErrorKind::Connection => ("Connection failed", BadgeTone::Danger),
                    ApiErrorKind::Cancelled => ("Cancelled", BadgeTone::Neutral),
                    _ => ("Check failed", BadgeTone::Danger),
                };
                self.key_status = format!("{label}. Please try again.");
                self.key_tone = tone;
            }
        }
    }

    fn forget_key(&mut self) {
        let _ = delete_settings();
        self.api_key.clear();
        self.validated_client = None;
        self.auto_scan = false;
        self.set_setup_step(SetupStep::ModeAndKey);
        self.key_status = "Saved key removed.".to_string();
        self.key_tone = BadgeTone::Neutral;
    }

    fn start_import_hash_list(&mut self, source: PathBuf) {
        if self.importing_db {
            return;
        }
        self.importing_db = true;
        self.key_status = "Importing SHA-256 hash list...".to_string();
        self.key_tone = BadgeTone::Neutral;
        let tx = self.event_tx.clone();
        let ctx_tx = tx;
        thread::spawn(move || {
            let result = import_hash_list(&source);
            let _ = ctx_tx.send(AppEvent::DbImported(result));
        });
    }

    fn toggle_monitor(&mut self) {
        let enabled = !self.monitor_enabled.load(Ordering::Relaxed);
        self.monitor_enabled.store(enabled, Ordering::Relaxed);
        if enabled {
            self.tracker = DriveTracker::default();
            self.monitor_status = "Waiting for USB drive...".to_string();
        } else {
            self.monitor_status = "Monitoring paused.".to_string();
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
        self.scan_status = format!("Scanning queued: {display}");
        self.scan_tone = BadgeTone::Neutral;
    }

    fn cancel_scans(&mut self) {
        for stop in self.jobs.values() {
            stop.store(true, Ordering::Relaxed);
        }
        self.scan_status = "Stopping scan...".to_string();
        self.scan_tone = BadgeTone::Warning;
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
            self.monitor_status = "Waiting for USB drive...".to_string();
        } else {
            self.monitor_status = format!("{} USB drive(s) ready", self.detected_paths.len());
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
                AppEvent::Scan(event) => self.handle_scan_event(event),
                AppEvent::OnlineDisabled { client, message } => {
                    if let Some(current) = &self.validated_client {
                        if Arc::ptr_eq(current, &client) {
                            self.validated_client = None;
                            self.set_setup_step(SetupStep::ModeAndKey);
                            self.key_status = format!(
                                "{message}. Fix the issue and validate again, or use Local Scan Only."
                            );
                            self.key_tone = BadgeTone::Danger;
                        }
                    }
                }
                AppEvent::DbImported(result) => {
                    self.importing_db = false;
                    match result {
                        Ok(count) => {
                            self.offline_db_count = OfflineHashDb::load().total_count();
                            self.key_status = format!("Offline database updated ({count} hashes).");
                            self.key_tone = BadgeTone::Safe;
                        }
                        Err(err) => {
                            self.key_status = err;
                            self.key_tone = BadgeTone::Danger;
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
                self.scan_status = format!("Scanning {}", path.display());
                self.scan_tone = BadgeTone::Neutral;
            }
            ScanEvent::Progress { files, .. } => {
                self.scan_status = format!("Scanning... {files} files checked");
                self.scan_tone = BadgeTone::Neutral;
            }
            ScanEvent::Lookup(_) => {
                self.scan_status = "Checking file hash online...".to_string();
                self.scan_tone = BadgeTone::Neutral;
            }
            ScanEvent::Finding(finding) => {
                self.results.push_back(finding);
                while self.results.len() > MAX_TABLE_ROWS {
                    self.results.pop_front();
                }
            }
            ScanEvent::Warning(msg) => {
                self.notice = format!("Warning: {msg}");
            }
            ScanEvent::Summary(summary) => {
                if summary.cancelled {
                    self.scan_status = "Scan stopped.".to_string();
                    self.scan_tone = BadgeTone::Neutral;
                } else if summary.malicious > 0 {
                    self.scan_status = format!(
                        "Threat detected: {} files checked, {} malicious.",
                        summary.files, summary.malicious
                    );
                    self.scan_tone = BadgeTone::Danger;
                } else if summary.flagged == 0 && !summary.incomplete {
                    self.scan_status =
                        format!("Safe: {} files checked, no threats found.", summary.files);
                    self.scan_tone = BadgeTone::Safe;
                } else {
                    self.scan_status = format!(
                        "Finished with warnings: {} files checked, {} flagged.",
                        summary.files, summary.flagged
                    );
                    self.scan_tone = BadgeTone::Warning;
                }
            }
        }
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("SafeUSB")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut tab = self.active_tab;
                if ui.selectable_value(&mut tab, ActiveTab::Help, "Guide").clicked()
                    || ui.selectable_value(&mut tab, ActiveTab::Scan, "Scanner").clicked()
                {
                    self.set_active_tab(tab);
                }
            });
        });

        ui.add_space(4.0);
        ui.separator();
        ui.add_space(8.0);
    }

    fn render_scan_tab(&mut self, ui: &mut egui::Ui) {
        if self.setup_step == SetupStep::ModeAndKey || !self.is_ready() {
            self.render_setup_step(ui);
        } else {
            self.render_drive_and_scan_step(ui);
        }
    }

    fn render_setup_step(&mut self, ui: &mut egui::Ui) {
        let busy = self.is_busy();
        ui.vertical_centered(|ui| {
            ui.add_space(16.0);
            ui.set_max_width(640.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new("Choose Scan Mode")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new(
                        "Check USB files online with VirusTotal or scan offline.",
                    )
                    .small()
                    .color(TEXT_MUTED),
                );
                ui.add_space(10.0);

                ui.add_enabled_ui(!busy, |ui| {
                    ui.horizontal(|ui| {
                        let prev = self.mode;
                        ui.radio_value(&mut self.mode, ScanMode::Online, "Online Check (VirusTotal)");
                        ui.add_space(12.0);
                        ui.radio_value(&mut self.mode, ScanMode::Local, "Offline Scan Only");
                        if self.mode != prev {
                            self.on_mode_changed();
                        }
                    });
                });

                ui.add_space(10.0);

                if self.mode == ScanMode::Online {
                    ui.label(egui::RichText::new("VirusTotal API Key").small().strong().color(TEXT_PRIMARY));
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let edit = egui::TextEdit::singleline(&mut self.api_key)
                            .password(!self.show_key)
                            .hint_text("Paste your API key here")
                            .desired_width(340.0);
                        if ui.add(edit).changed() {
                            self.on_key_changed();
                        }
                        ui.checkbox(&mut self.show_key, "Show");
                    });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.remember_key, "Save key");
                    });

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let can_validate = !self.api_key.trim().is_empty() && !self.validating;
                        if primary_button(ui, "Continue", can_validate).clicked() {
                            self.validate_key();
                        }
                        if !self.api_key.trim().is_empty() && ui.button("Remove Key").clicked() {
                            self.forget_key();
                        }
                        if ui.button("Get an API key").clicked() {
                            self.set_active_tab(ActiveTab::Help);
                        }
                    });
                } else {
                    ui.label(
                        egui::RichText::new(
                            "Checks offline hash database, autorun.inf, double extensions, and risky files.",
                        )
                        .small()
                        .color(TEXT_MUTED),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let db_text = format!("Offline DB: {} hashes", self.offline_db_count);
                        let db_tone = if self.offline_db_count > 10 {
                            BadgeTone::Safe
                        } else {
                            BadgeTone::Neutral
                        };
                        render_badge(ui, &db_text, db_tone);
                        if ui
                            .add_enabled(!self.importing_db, egui::Button::new("Import Hash List"))
                            .clicked()
                        {
                            if let Some(file) = rfd::FileDialog::new()
                                .add_filter("SHA-256 list", &["txt", "csv"])
                                .pick_file()
                            {
                                self.start_import_hash_list(file);
                            }
                        }
                    });
                    ui.add_space(10.0);
                    if primary_button(ui, "Continue", true).clicked() {
                        self.set_setup_step(SetupStep::DriveAndScan);
                    }
                }

                if self.validating || self.importing_db {
                    ui.add_space(8.0);
                    render_activity_bar(ui);
                }

                ui.add_space(10.0);
                render_badge(ui, &self.key_status, self.key_tone);
            });
        });
    }

    fn render_drive_and_scan_step(&mut self, ui: &mut egui::Ui) {
        let busy = self.is_busy();

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (mode_label, mode_tone) = match self.mode {
                    ScanMode::Online => ("Online Check Ready", BadgeTone::Safe),
                    ScanMode::Local => ("Offline Scan Only", BadgeTone::Warning),
                };
                render_badge(ui, mode_label, mode_tone);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(!busy, egui::Button::new("Change Mode"))
                        .clicked()
                    {
                        self.set_setup_step(SetupStep::ModeAndKey);
                    }
                });
            });
        });

        ui.add_space(8.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Select USB Drive")
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.detected_paths.is_empty() {
                        if self.monitor_enabled.load(Ordering::Relaxed) {
                            render_badge(ui, &self.monitor_status, BadgeTone::Warning);
                            render_usb_waiting_dots(ui);
                        } else {
                            render_badge(ui, &self.monitor_status, BadgeTone::Neutral);
                        }
                    } else {
                        render_badge(ui, &self.monitor_status, BadgeTone::Safe);
                    }
                });
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("drive_picker")
                    .selected_text(if self.selected_path.is_empty() {
                        "Choose a drive..."
                    } else {
                        &self.selected_path
                    })
                    .width(340.0)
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
                if primary_button(ui, "Scan Now", can_start).clicked() {
                    self.enqueue(PathBuf::from(&self.selected_path));
                }

                if busy && ui.button("Stop").clicked() {
                    self.cancel_scans();
                }
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .checkbox(
                        &mut self.auto_scan,
                        "Auto-scan new USB drives",
                    )
                    .changed()
                {
                    if self.auto_scan {
                        self.scan_attached_if_enabled();
                    }
                }

                ui.add_space(12.0);
                let monitor_label = if self.monitor_enabled.load(Ordering::Relaxed) {
                    "Pause"
                } else {
                    "Resume"
                };
                if ui.button(monitor_label).clicked() {
                    self.toggle_monitor();
                }
            });

            ui.add_space(8.0);
            if busy {
                render_activity_bar(ui);
                ui.add_space(6.0);
            }
            render_badge(ui, &self.scan_status, self.scan_tone);
            if !self.notice.is_empty() {
                ui.add_space(4.0);
                render_badge(ui, &self.notice, BadgeTone::Danger);
            }
        });

        ui.add_space(8.0);
        self.render_results_table(ui);

        ui.add_space(6.0);
        if ui.button("Clear").clicked() {
            self.results.clear();
        }
    }

    fn render_results_table(&self, ui: &mut egui::Ui) {
        let available_height = (ui.available_height() - 36.0).max(150.0);
        card_frame().show(ui, |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .max_scroll_height(available_height)
                .column(Column::initial(310.0).at_least(120.0))
                .column(Column::initial(190.0).at_least(100.0))
                .column(Column::remainder().at_least(150.0))
                .header(24.0, |mut header| {
                    header.col(|ui| {
                        ui.strong("File");
                    });
                    header.col(|ui| {
                        ui.strong("Status");
                    });
                    header.col(|ui| {
                        ui.strong("Info");
                    });
                })
                .body(|body| {
                    body.rows(26.0, self.results.len(), |mut row| {
                        let finding = &self.results[row.index()];
                        let tone = tone_for_severity(finding.severity);
                        row.col(|ui| {
                            ui.label(egui::RichText::new(&finding.path).color(TEXT_PRIMARY));
                        });
                        row.col(|ui| {
                            render_badge(ui, &finding.status, tone);
                        });
                        row.col(|ui| {
                            ui.label(egui::RichText::new(&finding.detail).color(TEXT_MUTED));
                        });
                    });
                });
        });
    }

    fn render_help_tab(&self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new("How to Get a VirusTotal API Key")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new("Follow these steps to enable online malware checks.")
                        .small()
                        .color(TEXT_MUTED),
                );
                ui.add_space(12.0);

                render_guide_step(ui, "1", "Create an Account", "Open VirusTotal and register a free personal account.");
                render_guide_step(ui, "2", "Verify and Sign In", "Confirm your email address, then sign in to your account.");
                render_guide_step(ui, "3", "Open API Key Menu", "Click your profile avatar at the top right and select API key.");
                render_guide_step(ui, "4", "Copy Your Key", "Copy your personal API key string (not the profile URL).");
                render_guide_step(ui, "5", "Connect to SafeUSB", "Paste the key in the Scanner tab and click Continue.");

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, "Create Account", true).clicked() {
                        let _ = open::that("https://www.virustotal.com/gui/join-us");
                    }
                    if ui.button("Sign In").clicked() {
                        let _ = open::that("https://www.virustotal.com/gui/sign-in");
                    }
                    if ui.button("GitHub").clicked() {
                        let _ = open::that("https://github.com/davizofficial");
                    }
                });
            });

            ui.add_space(10.0);

            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new("Privacy & Safety")
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    render_badge(ui, "No File Uploads", BadgeTone::Safe);
                    render_badge(ui, "SHA-256 Hash Only", BadgeTone::Neutral);
                    render_badge(ui, "Keep Antivirus On", BadgeTone::Warning);
                });
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "SafeUSB checks suspicious files before you open them and never uploads your file contents. \
                         For large-scale offline detection, import any SHA-256 .txt or .csv list (such as a MalwareBazaar export) \
                         using Import Hash List in Offline Scan Only mode.",
                    )
                    .small()
                    .color(TEXT_MUTED),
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
        });
    }
}

impl eframe::App for SafeUsbApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG_OFF_WHITE)
                    .inner_margin(egui::Margin::same(16.0)),
            )
            .show(ctx, |ui| {
                self.render_header(ui);
                let elapsed = self.transition_start.elapsed().as_secs_f32();
                let t = (elapsed / MOTION_DURATION_SECS).clamp(0.0, 1.0);
                let eased = 1.0 - (1.0 - t).powi(3);
                if t < 1.0 {
                    ctx.request_repaint();
                }
                ui.add_space((1.0 - eased) * 14.0);
                ui.set_opacity(eased);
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

fn primary_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> egui::Response {
    let button = egui::Button::new(
        egui::RichText::new(label)
            .color(egui::Color32::WHITE)
            .strong(),
    )
    .fill(if enabled {
        ACCENT_DARK
    } else {
        egui::Color32::from_rgb(180, 182, 186)
    });
    ui.add_enabled(enabled, button)
}

fn apply_modern_style(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "inter".to_string(),
        egui::FontData::from_static(INTER_FONT),
    );
    if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
        family.insert(0, "inter".to_string());
    }
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.animation_time = MOTION_DURATION_SECS;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size = egui::vec2(40.0, 24.0);
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::new(14.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::new(13.5, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::new(12.0, egui::FontFamily::Proportional),
    );

    let mut visuals = egui::Visuals::light();
    let rounding = egui::Rounding::same(6.0);
    visuals.window_rounding = rounding;
    visuals.panel_fill = BG_OFF_WHITE;
    visuals.extreme_bg_color = SURFACE_WHITE;
    visuals.faint_bg_color = SURFACE_GRAY;

    visuals.widgets.noninteractive.bg_fill = SURFACE_GRAY;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER_GRAY);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.rounding = rounding;

    visuals.widgets.inactive.bg_fill = SURFACE_GRAY;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER_GRAY);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.5_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.rounding = rounding;

    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(230, 228, 222);
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT_DARK);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.5_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.rounding = rounding;

    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(218, 216, 210);
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT_DARK);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.5_f32, TEXT_PRIMARY);
    visuals.widgets.active.rounding = rounding;

    visuals.selection.bg_fill = ACCENT_DARK;
    visuals.selection.stroke = egui::Stroke::new(1.5_f32, egui::Color32::WHITE);

    style.visuals = visuals;
    ctx.set_style(style);
}

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(SURFACE_WHITE)
        .stroke(egui::Stroke::new(1.0_f32, BORDER_GRAY))
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::same(14.0))
}

fn render_guide_step(ui: &mut egui::Ui, number: &str, title: &str, description: &str) {
    ui.horizontal(|ui| {
        egui::Frame::none()
            .fill(SURFACE_GRAY)
            .stroke(egui::Stroke::new(1.0_f32, BORDER_GRAY))
            .rounding(egui::Rounding::same(12.0))
            .inner_margin(egui::Margin::symmetric(8.0, 4.0))
            .show(ui, |ui| {
                ui.label(egui::RichText::new(number).small().strong().color(TEXT_PRIMARY));
            });
        ui.add_space(6.0);
        ui.vertical(|ui| {
            ui.label(egui::RichText::new(title).strong().color(TEXT_PRIMARY));
            ui.label(egui::RichText::new(description).small().color(TEXT_MUTED));
        });
    });
    ui.add_space(6.0);
}

fn render_badge(ui: &mut egui::Ui, text: &str, tone: BadgeTone) {
    let (bg, border, fg) = badge_palette(tone);
    egui::Frame::none()
        .fill(bg)
        .stroke(egui::Stroke::new(1.0_f32, border))
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(egui::Margin::symmetric(8.0, 4.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).small().strong().color(fg));
        });
}

fn badge_palette(tone: BadgeTone) -> (egui::Color32, egui::Color32, egui::Color32) {
    match tone {
        BadgeTone::Safe => (
            egui::Color32::from_rgb(220, 252, 231),
            egui::Color32::from_rgb(187, 247, 208),
            egui::Color32::from_rgb(22, 101, 52),
        ),
        BadgeTone::Warning => (
            egui::Color32::from_rgb(254, 243, 199),
            egui::Color32::from_rgb(253, 230, 138),
            egui::Color32::from_rgb(146, 64, 14),
        ),
        BadgeTone::Danger => (
            egui::Color32::from_rgb(254, 226, 226),
            egui::Color32::from_rgb(254, 202, 202),
            egui::Color32::from_rgb(153, 27, 27),
        ),
        BadgeTone::Neutral => (SURFACE_GRAY, BORDER_GRAY, TEXT_PRIMARY),
    }
}

fn render_usb_waiting_dots(ui: &mut egui::Ui) {
    let desired = egui::vec2(28.0, 16.0);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let time = ui.ctx().input(|i| i.time) as f32;
    for idx in 0..3 {
        let phase = ((time / MOTION_DURATION_SECS) - (idx as f32 * 0.2)).fract();
        let wave = 0.5 - 0.5 * (phase * std::f32::consts::PI * 2.0).cos();
        let cx = rect.left() + 5.0 + (idx as f32 * 9.0);
        let cy = rect.center().y - wave * 3.0;
        let alpha = (110.0 + wave * 145.0) as u8;
        let color = egui::Color32::from_rgba_unmultiplied(146, 64, 14, alpha);
        painter.circle_filled(egui::pos2(cx, cy), 2.5, color);
    }
    ui.ctx().request_repaint();
}

fn render_activity_bar(ui: &mut egui::Ui) {
    let desired_size = egui::vec2(ui.available_width(), 4.0);
    let (rect, _) = ui.allocate_exact_size(desired_size, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, egui::Rounding::same(2.0), SURFACE_GRAY);

    let time = ui.ctx().input(|i| i.time) as f32;
    let phase = (time / MOTION_DURATION_SECS).fract();
    let eased = 0.5 - 0.5 * (phase * std::f32::consts::PI * 2.0).cos();
    let bar_width = (rect.width() * 0.28).max(48.0);
    let x = rect.left() + (rect.width() - bar_width) * eased;
    let bar_rect = egui::Rect::from_min_size(egui::pos2(x, rect.top()), egui::vec2(bar_width, rect.height()));
    painter.rect_filled(bar_rect, egui::Rounding::same(2.0), ACCENT_DARK);
    ui.ctx().request_repaint();
}

fn tone_for_severity(severity: FindingSeverity) -> BadgeTone {
    match severity {
        FindingSeverity::Malicious => BadgeTone::Danger,
        FindingSeverity::Suspicious | FindingSeverity::Warning => BadgeTone::Warning,
        FindingSeverity::Clean => BadgeTone::Safe,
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
        let mut offline_db = OfflineHashDb::load();
        while !closed.load(Ordering::Relaxed) {
            let Ok(task) = rx.recv_timeout(Duration::from_millis(300)) else {
                continue;
            };
            offline_db.reload();
            let directory_str = task.path.to_string_lossy().into_owned();
            let _ = tx.send(AppEvent::Scan(ScanEvent::Started(task.path.clone())));
            ctx.request_repaint();

            let mut last_progress = Instant::now() - PROGRESS_THROTTLE;
            let mut log_failed = false;

            let summary = run_scan(
                &task.path,
                &extensions,
                task.client.as_deref(),
                Some(&offline_db),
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

                    let _ = tx.send(AppEvent::Scan(event));
                    ctx.request_repaint();
                },
            );

            let summary_event = ScanEvent::Summary(summary);
            if !log_failed {
                if let Err(err) = write_event_log(&log_path, &directory_str, &summary_event) {
                    let _ = tx.send(AppEvent::LogError(err));
                }
            }
            let _ = tx.send(AppEvent::Scan(summary_event));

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
