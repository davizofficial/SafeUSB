use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::paths::user_config_directory;

const EMBEDDED_DB: &[u8] = include_bytes!("../assets/db/malware_hashes.bin");
const DB_FILE_NAME: &str = "malware_hashes.bin";
const PREFIX_BYTES: usize = 16;
const FULL_HASH_BYTES: usize = 32;

pub struct OfflineHashDb {
    embedded_count: u64,
    bin_path: PathBuf,
    bin_count: u64,
}

impl OfflineHashDb {
    pub fn load() -> Self {
        let embedded_count = (EMBEDDED_DB.len() / PREFIX_BYTES) as u64;
        let bin_path = db_file_path();
        let bin_count = count_binary_records(&bin_path);
        Self {
            embedded_count,
            bin_path,
            bin_count,
        }
    }

    pub fn total_count(&self) -> u64 {
        self.embedded_count + self.bin_count
    }

    pub fn contains_hex(&self, hex_digest: &str) -> bool {
        let Some(full) = decode_sha256_hex(hex_digest) else {
            return false;
        };
        let mut prefix = [0u8; PREFIX_BYTES];
        prefix.copy_from_slice(&full[..PREFIX_BYTES]);
        if binary_search_slice(EMBEDDED_DB, &prefix) {
            return true;
        }
        if self.bin_count == 0 {
            return false;
        }
        binary_search_file(&self.bin_path, self.bin_count, &full).unwrap_or(false)
    }

    pub fn reload(&mut self) {
        self.bin_count = count_binary_records(&self.bin_path);
    }
}

fn db_file_path() -> PathBuf {
    user_config_directory().join(DB_FILE_NAME)
}

fn count_binary_records(path: &Path) -> u64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    meta.len() / FULL_HASH_BYTES as u64
}

fn binary_search_slice(data: &[u8], target: &[u8; PREFIX_BYTES]) -> bool {
    let count = data.len() / PREFIX_BYTES;
    let mut left = 0usize;
    let mut right = count;
    while left < right {
        let mid = left + (right - left) / 2;
        let offset = mid * PREFIX_BYTES;
        let entry = &data[offset..offset + PREFIX_BYTES];
        match entry.cmp(target.as_slice()) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => left = mid + 1,
            std::cmp::Ordering::Greater => right = mid,
        }
    }
    false
}

fn binary_search_file(path: &Path, count: u64, target: &[u8; FULL_HASH_BYTES]) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut left: u64 = 0;
    let mut right: u64 = count;
    let mut buf = [0u8; FULL_HASH_BYTES];

    while left < right {
        let mid = left + (right - left) / 2;
        file.seek(SeekFrom::Start(mid * FULL_HASH_BYTES as u64))?;
        file.read_exact(&mut buf)?;
        match buf.cmp(target) {
            std::cmp::Ordering::Equal => return Ok(true),
            std::cmp::Ordering::Less => left = mid + 1,
            std::cmp::Ordering::Greater => right = mid,
        }
    }
    Ok(false)
}

fn decode_sha256_hex(token: &str) -> Option<[u8; FULL_HASH_BYTES]> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let decoded = hex::decode(token).ok()?;
    let array: [u8; FULL_HASH_BYTES] = decoded.try_into().ok()?;
    Some(array)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_db_matches_eicar_and_sample_hash() {
        let db = OfflineHashDb::load();
        assert!(db.total_count() >= 1_200_000);
        assert!(db.contains_hex("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
        assert!(db.contains_hex("1d09c3512e0e65ceed5aff37ba78cc5334741a65a674415109839527b2130969"));
        assert!(!db.contains_hex(&"0".repeat(64)));
    }
}
