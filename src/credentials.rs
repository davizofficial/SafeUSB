use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::paths::user_config_directory;

const CONFIG_FILE_NAME: &str = "settings.json";

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredSettings {
    api_key: Option<String>,
    remember: Option<bool>,
    encrypted: Option<bool>,
}

fn config_file_path() -> PathBuf {
    user_config_directory().join(CONFIG_FILE_NAME)
}

pub fn save_api_key(api_key: &str) -> Result<(), String> {
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        return Err("API key is empty".to_string());
    }

    let config_dir = user_config_directory();
    fs::create_dir_all(&config_dir).map_err(|e| e.to_string())?;

    let (encoded, encrypted) = encode_secret(trimmed.as_bytes());
    let payload = StoredSettings {
        api_key: Some(encoded),
        remember: Some(true),
        encrypted: Some(encrypted),
    };

    let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    let target = config_file_path();
    let temp = target.with_extension("tmp");
    fs::write(&temp, json).map_err(|e| e.to_string())?;
    restrict_permissions(&temp);
    fs::rename(&temp, &target).map_err(|e| e.to_string())
}

pub fn load_api_key() -> Option<String> {
    let content = fs::read_to_string(config_file_path()).ok()?;
    let settings: StoredSettings = serde_json::from_str(&content).ok()?;
    let encoded = settings.api_key?.trim().to_string();
    if encoded.is_empty() {
        return None;
    }

    let raw = STANDARD.decode(encoded).ok()?;
    let bytes = decode_secret(&raw, settings.encrypted.unwrap_or(false))?;
    let key = String::from_utf8(bytes).ok()?;
    let trimmed = key.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub fn delete_settings() -> Result<(), String> {
    let path = config_file_path();
    if path.is_file() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &std::path::Path) {}

#[cfg(target_os = "windows")]
fn encode_secret(plain: &[u8]) -> (String, bool) {
    match dpapi_protect(plain) {
        Some(cipher) => (STANDARD.encode(cipher), true),
        None => (STANDARD.encode(plain), false),
    }
}

#[cfg(not(target_os = "windows"))]
fn encode_secret(plain: &[u8]) -> (String, bool) {
    (STANDARD.encode(plain), false)
}

#[cfg(target_os = "windows")]
fn decode_secret(raw: &[u8], encrypted: bool) -> Option<Vec<u8>> {
    if encrypted {
        dpapi_unprotect(raw)
    } else {
        Some(raw.to_vec())
    }
}

#[cfg(not(target_os = "windows"))]
fn decode_secret(raw: &[u8], encrypted: bool) -> Option<Vec<u8>> {
    if encrypted {
        None
    } else {
        Some(raw.to_vec())
    }
}

#[cfg(target_os = "windows")]
fn dpapi_protect(data: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).ok()?,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let desc: Vec<u16> = "SafeUSBKey\0".encode_utf16().collect();
    let ok = unsafe {
        CryptProtectData(
            &mut in_blob,
            desc.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let result = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Some(result)
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(cipher: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(cipher.len()).ok()?,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &mut in_blob,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let result = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Some(result)
}
