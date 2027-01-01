use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde::Deserialize;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_INTERVAL: Duration = Duration::from_secs(16);
const WAIT_SLICE: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiErrorKind {
    Auth,
    Quota,
    Connection,
    Http,
    InvalidResponse,
    InvalidHash,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub kind: ApiErrorKind,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationOutcome {
    Valid,
    Error(ApiError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisStats {
    pub malicious: u64,
    pub suspicious: u64,
    pub undetected: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupOutcome {
    Stats(AnalysisStats),
    Unknown,
    Error(ApiError),
}

#[derive(Deserialize)]
struct UserEnvelope {
    data: UserObject,
}

#[derive(Deserialize)]
struct UserObject {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct FileEnvelope {
    data: FileData,
}

#[derive(Deserialize)]
struct FileData {
    attributes: FileAttributes,
}

#[derive(Deserialize)]
struct FileAttributes {
    last_analysis_stats: RawAnalysisStats,
}

#[derive(Deserialize)]
struct RawAnalysisStats {
    malicious: u64,
    suspicious: u64,
    undetected: u64,
}

struct ClientState {
    next_request: Option<Instant>,
    cache: HashMap<String, LookupOutcome>,
    disabled: Option<ApiError>,
}

pub struct VirusTotalClient {
    api_key: String,
    interval: Duration,
    http: Client,
    state: Mutex<ClientState>,
}

impl VirusTotalClient {
    pub fn new(api_key: String) -> Result<Self, ApiError> {
        let http = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|_| ApiError {
                kind: ApiErrorKind::Connection,
                message: "Cannot initialize HTTP client".to_string(),
            })?;

        Ok(Self {
            api_key,
            interval: DEFAULT_INTERVAL,
            http,
            state: Mutex::new(ClientState {
                next_request: None,
                cache: HashMap::new(),
                disabled: None,
            }),
        })
    }

    pub fn validate(&self, stop: &AtomicBool) -> ValidationOutcome {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                return ValidationOutcome::Error(ApiError {
                    kind: ApiErrorKind::Connection,
                    message: "Client state unavailable".to_string(),
                })
            }
        };

        if let Some(err) = &guard.disabled {
            return ValidationOutcome::Error(err.clone());
        }

        if wait_for_slot(&mut guard, self.interval, stop).is_err() {
            return ValidationOutcome::Error(cancelled_error());
        }

        let outcome = validate_api_key_request(&self.http, &self.api_key);
        guard.next_request = Some(Instant::now() + self.interval);

        if let ValidationOutcome::Error(err) = &outcome {
            if matches!(err.kind, ApiErrorKind::Auth | ApiErrorKind::Quota) {
                guard.disabled = Some(err.clone());
            }
        }

        outcome
    }

    pub fn lookup(&self, digest: &str, stop: &AtomicBool) -> LookupOutcome {
        if !is_valid_sha256(digest) {
            return LookupOutcome::Error(ApiError {
                kind: ApiErrorKind::InvalidHash,
                message: "Invalid SHA256 hash".to_string(),
            });
        }

        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                return LookupOutcome::Error(ApiError {
                    kind: ApiErrorKind::Connection,
                    message: "Client state unavailable".to_string(),
                })
            }
        };

        if let Some(cached) = guard.cache.get(digest) {
            return cached.clone();
        }

        if let Some(err) = &guard.disabled {
            return LookupOutcome::Error(err.clone());
        }

        if wait_for_slot(&mut guard, self.interval, stop).is_err() {
            return LookupOutcome::Error(cancelled_error());
        }

        let outcome = lookup_hash_request(&self.http, &self.api_key, digest);
        guard.next_request = Some(Instant::now() + self.interval);

        match &outcome {
            LookupOutcome::Stats(_) | LookupOutcome::Unknown => {
                guard.cache.insert(digest.to_string(), outcome.clone());
            }
            LookupOutcome::Error(err) => {
                if matches!(err.kind, ApiErrorKind::Auth | ApiErrorKind::Quota) {
                    guard.disabled = Some(err.clone());
                }
            }
        }

        outcome
    }

    pub fn disabled_error(&self) -> Option<ApiError> {
        self.state.lock().ok().and_then(|g| g.disabled.clone())
    }
}

fn wait_for_slot(state: &mut ClientState, _interval: Duration, stop: &AtomicBool) -> Result<(), ()> {
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(());
        }
        let Some(deadline) = state.next_request else {
            return Ok(());
        };
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(WAIT_SLICE));
    }
}

fn validate_api_key_request(http: &Client, api_key: &str) -> ValidationOutcome {
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        return ValidationOutcome::Error(ApiError {
            kind: ApiErrorKind::Auth,
            message: "Invalid VirusTotal API key".to_string(),
        });
    }

    let mut url = match reqwest::Url::parse("https://www.virustotal.com/api/v3/users/") {
        Ok(u) => u,
        Err(_) => {
            return ValidationOutcome::Error(ApiError {
                kind: ApiErrorKind::Connection,
                message: "Cannot construct VirusTotal URL".to_string(),
            })
        }
    };
    if let Ok(mut segments) = url.path_segments_mut() {
        segments.pop_if_empty();
        segments.push(trimmed);
    }

    let response = match http.get(url).header("x-apikey", trimmed).send() {
        Ok(resp) => resp,
        Err(_) => {
            return ValidationOutcome::Error(ApiError {
                kind: ApiErrorKind::Connection,
                message: "Cannot connect to VirusTotal".to_string(),
            })
        }
    };

    let status = response.status().as_u16();
    if status != 200 {
        return ValidationOutcome::Error(http_status_error(status));
    }

    let parsed: UserEnvelope = match response.json() {
        Ok(data) => data,
        Err(_) => {
            return ValidationOutcome::Error(ApiError {
                kind: ApiErrorKind::InvalidResponse,
                message: "Unexpected VirusTotal response".to_string(),
            })
        }
    };

    if parsed.data.kind != "user" {
        return ValidationOutcome::Error(ApiError {
            kind: ApiErrorKind::InvalidResponse,
            message: "Unexpected VirusTotal response".to_string(),
        });
    }

    ValidationOutcome::Valid
}

fn lookup_hash_request(http: &Client, api_key: &str, digest: &str) -> LookupOutcome {
    let url = format!("https://www.virustotal.com/api/v3/files/{digest}");
    let response = match http.get(url).header("x-apikey", api_key.trim()).send() {
        Ok(resp) => resp,
        Err(_) => {
            return LookupOutcome::Error(ApiError {
                kind: ApiErrorKind::Connection,
                message: "Cannot connect to VirusTotal".to_string(),
            })
        }
    };

    let status = response.status().as_u16();
    if status == 404 {
        return LookupOutcome::Unknown;
    }
    if status != 200 {
        return LookupOutcome::Error(http_status_error(status));
    }

    let parsed: FileEnvelope = match response.json() {
        Ok(data) => data,
        Err(_) => {
            return LookupOutcome::Error(ApiError {
                kind: ApiErrorKind::InvalidResponse,
                message: "Unexpected VirusTotal response".to_string(),
            })
        }
    };

    let stats = parsed.data.attributes.last_analysis_stats;
    LookupOutcome::Stats(AnalysisStats {
        malicious: stats.malicious,
        suspicious: stats.suspicious,
        undetected: stats.undetected,
    })
}

fn http_status_error(status_code: u16) -> ApiError {
    match status_code {
        401 => ApiError {
            kind: ApiErrorKind::Auth,
            message: "Invalid VirusTotal API key".to_string(),
        },
        403 => ApiError {
            kind: ApiErrorKind::Auth,
            message: "VirusTotal access denied".to_string(),
        },
        429 => ApiError {
            kind: ApiErrorKind::Quota,
            message: "VirusTotal quota reached; online checks stopped for this session".to_string(),
        },
        _ => ApiError {
            kind: ApiErrorKind::Http,
            message: format!("VirusTotal HTTP {status_code}"),
        },
    }
}

fn cancelled_error() -> ApiError {
    ApiError {
        kind: ApiErrorKind::Cancelled,
        message: "Check cancelled".to_string(),
    }
}

pub fn is_valid_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sha256_format() {
        assert!(is_valid_sha256(&"a".repeat(64)));
        assert!(is_valid_sha256(&"0123456789abcdefABCDEF".repeat(2).chars().chain("0".repeat(20).chars()).collect::<String>()));
        assert!(!is_valid_sha256("short"));
        assert!(!is_valid_sha256(&"g".repeat(64)));
    }

    #[test]
    fn cancelled_before_request_returns_cancelled() {
        let client = VirusTotalClient::new("secret".to_string()).unwrap();
        let stop = AtomicBool::new(true);
        assert_eq!(
            client.validate(&stop),
            ValidationOutcome::Error(cancelled_error())
        );
        assert_eq!(
            client.lookup(&"a".repeat(64), &stop),
            LookupOutcome::Error(cancelled_error())
        );
    }

    #[test]
    fn invalid_hash_rejected_without_network() {
        let client = VirusTotalClient::new("secret".to_string()).unwrap();
        let stop = AtomicBool::new(false);
        let outcome = client.lookup("bad-hash", &stop);
        assert!(matches!(
            outcome,
            LookupOutcome::Error(ApiError {
                kind: ApiErrorKind::InvalidHash,
                ..
            })
        ));
    }
}
