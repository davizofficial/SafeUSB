use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::paths::user_config_directory;

const EMBEDDED_HASHES: &str = include_str!("../config/malware_hashes.txt");
const DB_FILE_NAME: &str = "malware_hashes.bin";
const HASH_BYTES: usize = 32;

pub struct OfflineHashDb {
    embedded: HashSet<[u8; HASH_BYTES]>,
    bin_path: PathBuf,
    bin_count: u64,
}

impl OfflineHashDb {
    pub fn load() -> Self {
        let mut embedded = HashSet::new();
        for line in EMBEDDED_HASHES.lines() {
            if let Some(digest) = extract_sha256_bytes(line) {
                embedded.insert(digest);
            }
        }
        let bin_path = db_file_path();
        let bin_count = count_binary_records(&bin_path);
        Self {
            embedded,
            bin_path,
            bin_count,
        }
    }

    pub fn total_count(&self) -> u64 {
        self.embedded.len() as u64 + self.bin_count
    }

    pub fn contains_hex(&self, hex_digest: &str) -> bool {
        let Some(target) = decode_sha256_hex(hex_digest) else {
            return false;
        };
        if self.embedded.contains(&target) {
            return true;
        }
        if self.bin_count == 0 {
            return false;
        }
        binary_search_file(&self.bin_path, self.bin_count, &target).unwrap_or(false)
    }

    pub fn reload(&mut self) {
        self.bin_count = count_binary_records(&self.bin_path);
    }
}

pub fn import_hash_list(source_path: &Path) -> Result<usize, String> {
    let file = File::open(source_path).map_err(|e| format!("Cannot open file: {e}"))?;
    let reader = BufReader::new(file);
    let mut hashes: Vec<[u8; HASH_BYTES]> = Vec::new();

    for line_result in reader.lines() {
        let line = line_result.map_err(|e| format!("Read error: {e}"))?;
        if let Some(digest) = extract_sha256_bytes(&line) {
            hashes.push(digest);
        }
    }

    if hashes.is_empty() {
        return Err("No valid SHA-256 hashes found in file.".to_string());
    }

    hashes.sort_unstable();
    hashes.dedup();

    let target = db_file_path();
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Cannot create config directory: {e}"))?;
    }

    let temp = target.with_extension("tmp");
    {
        let out_file = File::create(&temp).map_err(|e| format!("Cannot write database: {e}"))?;
        let mut writer = BufWriter::new(out_file);
        for digest in &hashes {
            writer
                .write_all(digest)
                .map_err(|e| format!("Write error: {e}"))?;
        }
        writer.flush().map_err(|e| format!("Flush error: {e}"))?;
    }

    fs::rename(&temp, &target).map_err(|e| format!("Cannot save database: {e}"))?;
    Ok(hashes.len())
}

fn db_file_path() -> PathBuf {
    user_config_directory().join(DB_FILE_NAME)
}

fn count_binary_records(path: &Path) -> u64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    meta.len() / HASH_BYTES as u64
}

fn binary_search_file(path: &Path, count: u64, target: &[u8; HASH_BYTES]) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut left: u64 = 0;
    let mut right: u64 = count;
    let mut buf = [0u8; HASH_BYTES];

    while left < right {
        let mid = left + (right - left) / 2;
        file.seek(SeekFrom::Start(mid * HASH_BYTES as u64))?;
        file.read_exact(&mut buf)?;
        match buf.cmp(target) {
            std::cmp::Ordering::Equal => return Ok(true),
            std::cmp::Ordering::Less => left = mid + 1,
            std::cmp::Ordering::Greater => right = mid,
        }
    }
    Ok(false)
}

fn extract_sha256_bytes(line: &str) -> Option<[u8; HASH_BYTES]> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    for token in trimmed.split(|c: char| c == ',' || c == ';' || c.is_whitespace() || c == '"') {
        if let Some(bytes) = decode_sha256_hex(token) {
            return Some(bytes);
        }
    }
    None
}

fn decode_sha256_hex(token: &str) -> Option<[u8; HASH_BYTES]> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let decoded = hex::decode(token).ok()?;
    let array: [u8; HASH_BYTES] = decoded.try_into().ok()?;
    Some(array)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_matches_eicar_sha256() {
        let db = OfflineHashDb {
            embedded: EMBEDDED_HASHES
                .lines()
                .filter_map(extract_sha256_bytes)
                .collect(),
            bin_path: PathBuf::from("/nonexistent/safeusb_test.bin"),
            bin_count: 0,
        };
        assert!(db.contains_hex("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
        assert!(!db.contains_hex(&"0".repeat(64)));
    }

    #[test]
    fn binary_search_finds_imported_hashes() {
        let dir = std::env::temp_dir().join(format!("safeusb_db_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let h1 = decode_sha256_hex(&"1".repeat(64)).unwrap();
        let h2 = decode_sha256_hex(&"a".repeat(64)).unwrap();
        let bin_path = dir.join("test.bin");
        let mut out = File::create(&bin_path).unwrap();
        out.write_all(&h1).unwrap();
        out.write_all(&h2).unwrap();
        out.flush().unwrap();

        assert!(binary_search_file(&bin_path, 2, &h1).unwrap());
        assert!(binary_search_file(&bin_path, 2, &h2).unwrap());
        assert!(!binary_search_file(&bin_path, 2, &decode_sha256_hex(&"f".repeat(64)).unwrap()).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
