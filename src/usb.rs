use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbEntry {
    pub id: String,
    pub path: PathBuf,
}

#[derive(Debug, Default)]
pub struct DriveTracker {
    paths: HashSet<PathBuf>,
    identities: HashMap<PathBuf, String>,
}

impl DriveTracker {
    pub fn paths(&self) -> Vec<PathBuf> {
        let mut sorted: Vec<PathBuf> = self.paths.iter().cloned().collect();
        sorted.sort();
        sorted
    }

    pub fn update_entries(&mut self, entries: Vec<UsbEntry>) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let mut current: HashMap<PathBuf, String> = HashMap::new();
        for entry in entries {
            let id = if entry.id.is_empty() {
                entry.path.to_string_lossy().into_owned()
            } else {
                entry.id
            };
            current.insert(entry.path, id);
        }

        let mut added = BTreeSet::new();
        let mut removed = BTreeSet::new();

        for (path, id) in &current {
            match self.identities.get(path) {
                None => {
                    added.insert(path.clone());
                }
                Some(prev_id) if prev_id != id => {
                    added.insert(path.clone());
                    removed.insert(path.clone());
                }
                Some(_) => {}
            }
        }

        for path in &self.paths {
            if !current.contains_key(path) {
                removed.insert(path.clone());
            }
        }

        self.paths = current.keys().cloned().collect();
        self.identities = current;

        (added.into_iter().collect(), removed.into_iter().collect())
    }
}

pub fn detect_usb_entries() -> Vec<UsbEntry> {
    #[cfg(target_os = "windows")]
    {
        windows_ready_usb_entries()
    }

    #[cfg(target_os = "linux")]
    {
        linux_usb_entries()
    }

    #[cfg(target_os = "macos")]
    {
        mac_external_entries()
    }

    #[cfg(all(
        not(target_os = "windows"),
        not(target_os = "linux"),
        not(target_os = "macos")
    ))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn linux_usb_entries() -> Vec<UsbEntry> {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let Some(device) = parts.next() else {
            continue;
        };
        let Some(raw_mount) = parts.next() else {
            continue;
        };
        if !device.starts_with("/dev/") {
            continue;
        }
        let Some(base) = linux_base_block_device(device) else {
            continue;
        };
        if !sysfs_is_removable(&base) && !sysfs_is_usb(&base) {
            continue;
        }
        let mount_path = PathBuf::from(unescape_proc_mount(raw_mount));
        if mount_path.is_dir() {
            seen.insert(mount_path);
        }
    }
    seen.into_iter()
        .map(|path| UsbEntry {
            id: path.to_string_lossy().into_owned(),
            path,
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn linux_base_block_device(dev_path: &str) -> Option<String> {
    let name = std::path::Path::new(dev_path).file_name()?.to_str()?;
    if (name.starts_with("nvme") || name.starts_with("mmcblk")) && name.contains('p') {
        if let Some((base, suffix)) = name.rsplit_once('p') {
            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
                return Some(base.to_string());
            }
        }
    }
    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(any(target_os = "linux", test))]
fn unescape_proc_mount(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            if let Ok(octal) = std::str::from_utf8(&bytes[i + 1..i + 4]) {
                if let Ok(code) = u8::from_str_radix(octal, 8) {
                    out.push(code as char);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

#[cfg(target_os = "linux")]
fn sysfs_is_removable(base: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/block/{base}/removable"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn sysfs_is_usb(base: &str) -> bool {
    std::fs::canonicalize(format!("/sys/class/block/{base}/device"))
        .map(|p| p.to_string_lossy().to_lowercase().contains("/usb"))
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn mac_external_entries() -> Vec<UsbEntry> {
    let Some(root_bytes) = run_command_bytes("diskutil", &["list", "-plist"]) else {
        return Vec::new();
    };
    let Ok(plist::Value::Dictionary(root)) = plist::from_bytes(&root_bytes) else {
        return Vec::new();
    };
    let Some(plist::Value::Array(disks)) = root.get("AllDisksAndPartitions") else {
        return Vec::new();
    };

    let mut mounts = BTreeSet::new();
    for disk in disks {
        let Some(dict) = disk.as_dictionary() else {
            continue;
        };
        let Some(device) = dict.get("DeviceIdentifier").and_then(|v| v.as_string()) else {
            continue;
        };
        let Some(info_bytes) = run_command_bytes("diskutil", &["info", "-plist", device]) else {
            continue;
        };
        let Ok(plist::Value::Dictionary(info)) = plist::from_bytes(&info_bytes) else {
            continue;
        };
        let is_internal = info
            .get("Internal")
            .and_then(|v| v.as_boolean())
            .unwrap_or(true);
        if is_internal {
            continue;
        }
        collect_mac_mountpoints(disk, &mut mounts);
    }

    mounts
        .into_iter()
        .filter(|p| p.is_dir())
        .map(|path| UsbEntry {
            id: path.to_string_lossy().into_owned(),
            path,
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn collect_mac_mountpoints(value: &plist::Value, out: &mut BTreeSet<PathBuf>) {
    let Some(dict) = value.as_dictionary() else {
        return;
    };
    if let Some(mount) = dict.get("MountPoint").and_then(|v| v.as_string()) {
        if !mount.is_empty() {
            out.insert(PathBuf::from(mount));
        }
    }
    for key in ["Partitions", "APFSVolumes"] {
        if let Some(plist::Value::Array(children)) = dict.get(key) {
            for child in children {
                collect_mac_mountpoints(child, out);
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn run_command_bytes(program: &str, args: &[&str]) -> Option<Vec<u8>> {
    let output = std::process::Command::new(program).args(args).output().ok()?;
    if output.status.success() {
        Some(output.stdout)
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn windows_ready_usb_entries() -> Vec<UsbEntry> {
    if let Some(entries) = windows_usb_volumes_ps() {
        return entries;
    }
    if let Some(entries) = windows_usb_wmi_ps() {
        return entries;
    }
    windows_removable_drive_roots()
        .into_iter()
        .filter(|p| drive_is_ready(p))
        .map(|path| UsbEntry {
            id: path.to_string_lossy().into_owned(),
            path,
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn windows_usb_volumes_ps() -> Option<Vec<UsbEntry>> {
    let script = concat!(
        "Get-Disk | Where-Object BusType -eq 'USB' | ",
        "Get-Partition | Get-Volume | ",
        "Select-Object DriveLetter,Path,UniqueId,FileSystem | ",
        "ConvertTo-Json -Compress"
    );
    let value = run_powershell_json(script)?;
    let items = json_value_to_array(value);
    let mut ready = Vec::new();
    for item in items {
        let Some(fs) = item.get("FileSystem").and_then(|v| v.as_str()) else {
            continue;
        };
        if fs.is_empty() {
            continue;
        }
        let path_str = if let Some(dl) = item.get("DriveLetter").and_then(|v| v.as_str()) {
            if dl.is_empty() {
                continue;
            }
            format!("{dl}:\\")
        } else if let Some(p) = item.get("Path").and_then(|v| v.as_str()) {
            if p.is_empty() {
                continue;
            }
            if p.ends_with('\\') {
                p.to_string()
            } else {
                format!("{p}\\")
            }
        } else {
            continue;
        };

        let path = PathBuf::from(&path_str);
        if !drive_is_ready(&path) {
            continue;
        }
        let id = item
            .get("UniqueId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| item.get("Path").and_then(|v| v.as_str()))
            .unwrap_or(&path_str)
            .to_string();
        ready.push(UsbEntry { id, path });
    }
    Some(ready)
}

#[cfg(target_os = "windows")]
fn windows_usb_wmi_ps() -> Option<Vec<UsbEntry>> {
    let script = concat!(
        "Get-CimInstance Win32_DiskDrive | Where-Object InterfaceType -eq 'USB' | ",
        "ForEach-Object { $_ | Get-CimAssociatedInstance -ResultClassName Win32_DiskPartition | ",
        "Get-CimAssociatedInstance -ResultClassName Win32_LogicalDisk } | ",
        "Select-Object DeviceID | ConvertTo-Json -Compress"
    );
    let value = run_powershell_json(script)?;
    let items = json_value_to_array(value);
    let mut ready = Vec::new();
    for item in items {
        let Some(device_id) = item.get("DeviceID").and_then(|v| v.as_str()) else {
            continue;
        };
        if device_id.is_empty() {
            continue;
        }
        let path = PathBuf::from(format!("{device_id}\\"));
        if drive_is_ready(&path) {
            ready.push(UsbEntry {
                id: device_id.to_string(),
                path,
            });
        }
    }
    Some(ready)
}

#[cfg(target_os = "windows")]
fn run_powershell_json(command: &str) -> Option<serde_json::Value> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let full_cmd = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {command}"
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &full_cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

#[cfg(target_os = "windows")]
fn json_value_to_array(value: serde_json::Value) -> Vec<serde_json::Value> {
    match value {
        serde_json::Value::Array(arr) => arr,
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    }
}

#[cfg(target_os = "windows")]
fn windows_removable_drive_roots() -> Vec<PathBuf> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDriveStringsW};

    const DRIVE_REMOVABLE: u32 = 2;

    let required = unsafe { GetLogicalDriveStringsW(0, std::ptr::null_mut()) };
    if required == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u16; required as usize + 1];
    let copied = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
    if copied == 0 {
        return Vec::new();
    }
    let slice = &buf[..copied as usize];
    let mut roots = Vec::new();
    for segment in slice.split(|&c| c == 0) {
        if segment.is_empty() {
            continue;
        }
        let s = String::from_utf16_lossy(segment);
        let path = PathBuf::from(&s);
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if dtype == DRIVE_REMOVABLE {
            roots.push(path);
        }
    }
    roots
}

#[cfg(target_os = "windows")]
fn drive_is_ready(path: &std::path::Path) -> bool {
    std::fs::read_dir(path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_detects_arrivals_removals_and_replacements() {
        let mut tracker = DriveTracker::default();
        let (added, removed) = tracker.update_entries(vec![
            UsbEntry {
                id: "a".to_string(),
                path: PathBuf::from("/mnt/a"),
            },
            UsbEntry {
                id: "b".to_string(),
                path: PathBuf::from("/mnt/b"),
            },
        ]);
        assert_eq!(
            added,
            vec![PathBuf::from("/mnt/a"), PathBuf::from("/mnt/b")]
        );
        assert!(removed.is_empty());

        let (added, removed) = tracker.update_entries(vec![UsbEntry {
            id: "a2".to_string(),
            path: PathBuf::from("/mnt/a"),
        }]);
        assert_eq!(added, vec![PathBuf::from("/mnt/a")]);
        assert_eq!(
            removed,
            vec![PathBuf::from("/mnt/a"), PathBuf::from("/mnt/b")]
        );
    }

    #[test]
    fn parses_linux_block_device_names() {
        assert_eq!(linux_base_block_device("/dev/sdb1"), Some("sdb".to_string()));
        assert_eq!(
            linux_base_block_device("/dev/nvme0n1p1"),
            Some("nvme0n1".to_string())
        );
        assert_eq!(
            linux_base_block_device("/dev/mmcblk0p1"),
            Some("mmcblk0".to_string())
        );
    }

    #[test]
    fn unescapes_proc_mount_spaces() {
        assert_eq!(
            unescape_proc_mount("/media/user/MY\\040USB"),
            "/media/user/MY USB"
        );
    }
}
