use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::{classify_local_risk, LocalRiskKind};
use crate::offline_db::OfflineHashDb;
use crate::virustotal::{LookupOutcome, VirusTotalClient};

const HASH_CHUNK_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingSeverity {
    Malicious,
    Suspicious,
    Warning,
    Clean,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanFinding {
    pub path: String,
    pub hash: Option<String>,
    pub status: String,
    pub detail: String,
    #[serde(skip)]
    pub severity: FindingSeverity,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub directory: String,
    pub files: u64,
    pub flagged: u64,
    pub errors: u64,
    pub malicious: u64,
    pub suspicious: u64,
    pub online_errors: u64,
    pub incomplete: bool,
    pub cancelled: bool,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Started(PathBuf),
    Progress { path: String, files: u64 },
    Lookup(String),
    Finding(ScanFinding),
    Warning(String),
    Summary(ScanSummary),
}

pub fn run_scan(
    directory: &Path,
    extensions: &HashSet<String>,
    client: Option<&VirusTotalClient>,
    offline_db: Option<&OfflineHashDb>,
    stop: &AtomicBool,
    mut emit: impl FnMut(ScanEvent),
) -> ScanSummary {
    let mut summary = ScanSummary {
        directory: directory.to_string_lossy().into_owned(),
        files: 0,
        flagged: 0,
        errors: 0,
        malicious: 0,
        suspicious: 0,
        online_errors: 0,
        incomplete: false,
        cancelled: false,
    };

    if !directory.is_dir() {
        record_error(
            &mut summary,
            format!("Directory not accessible: {}", directory.display()),
            &mut emit,
        );
        summary.cancelled = stop.load(Ordering::Relaxed);
        summary.incomplete = summary.incomplete || summary.cancelled;
        return summary;
    }

    let mut stack = vec![directory.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(iter) => iter,
            Err(err) => {
                record_error(&mut summary, err.to_string(), &mut emit);
                continue;
            }
        };

        for entry_result in entries {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let entry = match entry_result {
                Ok(e) => e,
                Err(err) => {
                    record_error(&mut summary, err.to_string(), &mut emit);
                    continue;
                }
            };
            let path = entry.path();
            match is_link(&path) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(err) => {
                    record_error(&mut summary, err.to_string(), &mut emit);
                    continue;
                }
            }

            if path.is_dir() {
                stack.push(path);
                continue;
            }

            summary.files += 1;
            let path_str = path.to_string_lossy().into_owned();
            emit(ScanEvent::Progress {
                path: path_str.clone(),
                files: summary.files,
            });

            let Some(risk_kind) = classify_local_risk(&path, extensions) else {
                continue;
            };

            summary.flagged += 1;
            let digest = match hash_file_sha256(&path, stop) {
                Ok(Some(hash)) => hash,
                Ok(None) => break,
                Err(err) => {
                    let msg = err.to_string();
                    record_error(&mut summary, msg.clone(), &mut emit);
                    emit(ScanEvent::Finding(ScanFinding {
                        path: path_str,
                        hash: None,
                        status: "UNREADABLE".to_string(),
                        detail: msg,
                        severity: FindingSeverity::Warning,
                    }));
                    continue;
                }
            };

            let finding = evaluate_finding(
                path_str,
                digest,
                risk_kind,
                client,
                offline_db,
                stop,
                &mut summary,
                &mut emit,
            );
            if stop.load(Ordering::Relaxed) {
                break;
            }
            emit(ScanEvent::Finding(finding));
        }
    }

    summary.cancelled = stop.load(Ordering::Relaxed);
    summary.incomplete = summary.incomplete || summary.cancelled;
    summary
}

fn evaluate_finding(
    path: String,
    digest: String,
    risk_kind: LocalRiskKind,
    client: Option<&VirusTotalClient>,
    offline_db: Option<&OfflineHashDb>,
    stop: &AtomicBool,
    summary: &mut ScanSummary,
    emit: &mut impl FnMut(ScanEvent),
) -> ScanFinding {
    if offline_db.is_some_and(|db| db.contains_hex(&digest)) {
        summary.malicious += 1;
        return ScanFinding {
            path,
            hash: Some(digest),
            status: "MALICIOUS (Offline DB)".to_string(),
            detail: "Matched known malware hash in offline database; do not open".to_string(),
            severity: FindingSeverity::Malicious,
        };
    }

    let Some(vt) = client else {
        summary.incomplete = true;
        return match risk_kind {
            LocalRiskKind::AutorunInf => ScanFinding {
                path,
                hash: Some(digest),
                status: "SUSPICIOUS - autorun.inf".to_string(),
                detail: "Autorun configuration file often used by USB worms".to_string(),
                severity: FindingSeverity::Suspicious,
            },
            LocalRiskKind::DoubleExtension => ScanFinding {
                path,
                hash: Some(digest),
                status: "SUSPICIOUS - double extension".to_string(),
                detail: "File disguises an executable or script behind a document/media extension"
                    .to_string(),
                severity: FindingSeverity::Suspicious,
            },
            LocalRiskKind::RiskyExtension => ScanFinding {
                path,
                hash: Some(digest),
                status: "RISKY - extension".to_string(),
                detail: "Not checked by antivirus".to_string(),
                severity: FindingSeverity::Warning,
            },
        };
    };

    emit(ScanEvent::Lookup(path.clone()));
    match vt.lookup(&digest, stop) {
        LookupOutcome::Stats(stats) => {
            if stats.malicious > 0 {
                summary.malicious += 1;
                ScanFinding {
                    path,
                    hash: Some(digest),
                    status: "MALICIOUS (VT)".to_string(),
                    detail: format!(
                        "{} engines detected this file; do not open it",
                        stats.malicious
                    ),
                    severity: FindingSeverity::Malicious,
                }
            } else if stats.suspicious > 0 {
                summary.suspicious += 1;
                ScanFinding {
                    path,
                    hash: Some(digest),
                    status: "SUSPICIOUS (VT)".to_string(),
                    detail: format!(
                        "{} engines flagged this file as suspicious",
                        stats.suspicious
                    ),
                    severity: FindingSeverity::Suspicious,
                }
            } else {
                ScanFinding {
                    path,
                    hash: Some(digest),
                    status: "VT NO DETECTIONS".to_string(),
                    detail: "No detections reported; this does not guarantee safety".to_string(),
                    severity: FindingSeverity::Clean,
                }
            }
        }
        LookupOutcome::Unknown => {
            summary.online_errors += 1;
            summary.incomplete = true;
            ScanFinding {
                path,
                hash: Some(digest),
                status: "VT UNVERIFIED".to_string(),
                detail: "Hash unknown to VirusTotal; this does not mean it is safe".to_string(),
                severity: FindingSeverity::Warning,
            }
        }
        LookupOutcome::Error(err) => {
            summary.online_errors += 1;
            summary.incomplete = true;
            ScanFinding {
                path,
                hash: Some(digest),
                status: "VT UNVERIFIED".to_string(),
                detail: err.message,
                severity: FindingSeverity::Warning,
            }
        }
    }
}

fn record_error(
    summary: &mut ScanSummary,
    message: String,
    emit: &mut impl FnMut(ScanEvent),
) {
    summary.errors += 1;
    summary.incomplete = true;
    emit(ScanEvent::Warning(message));
}

pub fn hash_file_sha256(path: &Path, stop: &AtomicBool) -> io::Result<Option<String>> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_CHUNK_SIZE];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(Some(hex::encode(hasher.finalize())))
}

fn is_link(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(true);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_extensions;

    #[test]
    fn offline_scan_flags_risky_extension_and_hashes_file() {
        let dir = std::env::temp_dir().join(format!("safeusb_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let risky = dir.join("sample.exe");
        fs::write(&risky, b"test contents").unwrap();
        fs::write(dir.join("notes.txt"), b"notes").unwrap();

        let exts = parse_extensions(".exe\n");
        let stop = AtomicBool::new(false);
        let mut events = Vec::new();
        let summary = run_scan(&dir, &exts, None, None, &stop, |ev| events.push(ev));

        assert_eq!(summary.files, 2);
        assert_eq!(summary.flagged, 1);
        assert!(summary.incomplete);
        assert!(!summary.cancelled);

        let findings: Vec<ScanFinding> = events
            .into_iter()
            .filter_map(|ev| match ev {
                ScanEvent::Finding(f) => Some(f),
                _ => None,
            })
            .collect();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].status, "RISKY - extension");
        assert!(findings[0].hash.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancel_before_scan_stops_immediately() {
        let dir = std::env::temp_dir();
        let exts = parse_extensions(".exe\n");
        let stop = AtomicBool::new(true);
        let summary = run_scan(&dir, &exts, None, None, &stop, |_| {});
        assert!(summary.cancelled);
        assert!(summary.incomplete);
        assert_eq!(summary.files, 0);
    }
}
