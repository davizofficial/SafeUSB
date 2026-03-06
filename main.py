import os
import time
import sys
import platform
import ctypes
import json
import subprocess
import plistlib
import psutil
import random
from scanner.scan import scan_directory
from utils.virustotal import check_virustotal
from datetime import datetime

# Colors
GREEN = "\033[92m"
RED = "\033[91m"
RESET = "\033[0m"

# Enable ANSI colors on Windows
if platform.system().lower() == "windows":
    os.system('color')

TIPS = [
    "Tip: Always eject your USB safely to avoid corruption.",
    "Tip: Don't run unknown .exe files from USB drives.",
    "Tip: Update your antivirus regularly.",
    "Tip: Never trust files with double extensions (e.g., file.txt.exe).",
    "Tip: Scan before opening any file from removable media.",
]

BANNER = """
========================================================
                 SAFEUSB - USB Scanner
         Scans removable storage for suspicious files
                 Coded by Daviz Arva
========================================================
"""

def log_results(results, log_path):
    with open(log_path, 'a') as log_file:
        log_file.write(f"\n--- Scan at {datetime.now()} ---\n")
        if results:
            for item in results:
                log_file.write(f"[!] {item['path']} | SHA256: {item['hash']}\n")
        else:
            log_file.write("No suspicious files found.\n")

def _debug_enabled():
    return os.environ.get("SAFEUSB_DEBUG", "").strip().lower() in {"1", "true", "yes", "y", "on"}

def _run_command_bytes(args, *, timeout=10):
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except Exception:
        return None

    if completed.returncode != 0:
        if _debug_enabled():
            stderr = (completed.stderr or b"").decode("utf-8", errors="replace").strip()
            if stderr:
                print(f"\n[debug] Command failed: {' '.join(args)} :: {stderr}")
        return None

    return completed.stdout or b""

def _run_powershell_json(command):
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except Exception:
        return None

def _mac_external_mountpoints():
    if platform.system().lower() != "darwin":
        return []

    out = _run_command_bytes(["diskutil", "list", "-plist"], timeout=10)
    if not out:
        return []

    try:
        data = plistlib.loads(out)
    except Exception:
        return []

    disks = data.get("AllDisksAndPartitions", []) or []

    def collect_mountpoints(node):
        mountpoints = []
        if isinstance(node, dict):
            mount_point = node.get("MountPoint")
            if mount_point:
                mountpoints.append(mount_point)
            for key in ("Partitions", "APFSVolumes"):
                for child in node.get(key, []) or []:
                    mountpoints.extend(collect_mountpoints(child))
        return mountpoints

    external_mounts = []
    for disk in disks:
        device = disk.get("DeviceIdentifier")
        if not device:
            continue

        info_out = _run_command_bytes(["diskutil", "info", "-plist", device], timeout=10)
        if not info_out:
            continue

        try:
            info = plistlib.loads(info_out)
        except Exception:
            continue

        is_external = not info.get("Internal", True)
        if not is_external:
            continue

        for mount_point in collect_mountpoints(disk):
            if os.path.isdir(mount_point):
                external_mounts.append(mount_point)

    return sorted(set(external_mounts))

def _linux_usb_mountpoints():
    if platform.system().lower() != "linux":
        return []

    def base_block_device(dev_path):
        name = os.path.basename(dev_path)
        # nvme0n1p1 -> nvme0n1, sdb1 -> sdb, mmcblk0p1 -> mmcblk0
        if (name.startswith("nvme") or name.startswith("mmcblk")) and "p" in name:
            return name.rsplit("p", 1)[0]
        while name and name[-1].isdigit():
            name = name[:-1]
        return name

    def sysfs_is_removable(base):
        try:
            with open(f"/sys/class/block/{base}/removable", "r", encoding="utf-8") as f:
                return f.read().strip() == "1"
        except OSError:
            return False

    def sysfs_is_usb(base):
        try:
            device_link = os.path.realpath(f"/sys/class/block/{base}/device")
            return "/usb" in device_link.lower()
        except OSError:
            return False

    mountpoints = []
    for part in psutil.disk_partitions(all=False):
        device = part.device or ""
        if not device.startswith("/dev/"):
            continue
        base = base_block_device(device)
        if not base:
            continue
        if sysfs_is_removable(base) or sysfs_is_usb(base):
            if os.path.isdir(part.mountpoint):
                mountpoints.append(part.mountpoint)

    return sorted(set(mountpoints))

    if completed.returncode != 0:
        if _debug_enabled():
            stderr = (completed.stderr or "").strip()
            if stderr:
                print(f"\n[debug] PowerShell failed: {stderr}")
        return None

    output = (completed.stdout or "").strip()
    if not output:
        return None

    try:
        return json.loads(output)
    except json.JSONDecodeError:
        if _debug_enabled():
            print("\n[debug] Failed to parse PowerShell JSON output.")
        return None

def _windows_volumes():
    """
    Uses Win32_Volume to list mounted volumes, including those without drive letters.
    Returns a list of dicts.
    """
    command = (
        "Get-CimInstance -ClassName Win32_Volume | "
        "Select-Object Name,DriveLetter,Label,FileSystem,DriveType,Capacity,FreeSpace,BootVolume,SystemVolume | "
        "ConvertTo-Json -Compress"
    )
    data = _run_powershell_json(command)
    if data is None:
        return None
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    return None

def _windows_usb_volumes():
    """
    Returns volumes that belong to USB disks using PowerShell storage cmdlets.
    """
    command = (
        "Get-Disk | Where-Object BusType -eq 'USB' | "
        "Get-Partition | Get-Volume | "
        "Select-Object DriveLetter,Path,UniqueId,FileSystem,FileSystemLabel | "
        "ConvertTo-Json -Compress"
    )
    data = _run_powershell_json(command)
    if data is None:
        return None
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    return None

def _windows_usb_logical_disks_wmi():
    """
    Fallback that finds USB logical disks via WMI associations.
    Returns list of dicts with at least DeviceID (like 'E:').
    """
    command = (
        "Get-CimInstance Win32_DiskDrive | Where-Object InterfaceType -eq 'USB' | "
        "ForEach-Object { $_ | Get-CimAssociatedInstance -ResultClassName Win32_DiskPartition | "
        "Get-CimAssociatedInstance -ResultClassName Win32_LogicalDisk } | "
        "Select-Object DeviceID,VolumeName,FileSystem | "
        "ConvertTo-Json -Compress"
    )
    data = _run_powershell_json(command)
    if data is None:
        return None
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    return None

def _windows_ready_usb_entries():
    """
    Returns list of entries: {"id": <stable>, "path": <scan-path>} that are ready.
    Prefers USB Bus detection; falls back to DRIVE_REMOVABLE letters.
    """
    if platform.system().lower() != "windows":
        return []

    volumes = _windows_usb_volumes()
    if volumes is not None:
        ready = []
        for volume in volumes:
            try:
                fs = volume.get("FileSystem")
                if not fs:
                    continue

                drive_letter = volume.get("DriveLetter")
                path = None
                if drive_letter:
                    path = f"{drive_letter}:\\"
                else:
                    path = volume.get("Path")
                    if path and not path.endswith("\\"):
                        path += "\\"

                if not path:
                    continue

                if _drive_is_ready(path):
                    volume_id = volume.get("UniqueId") or volume.get("Path") or path
                    ready.append({"id": volume_id, "path": path})
            except Exception:
                continue

        if _debug_enabled():
            all_paths = []
            for volume in volumes:
                dl = volume.get("DriveLetter")
                p = f"{dl}:\\" if dl else volume.get("Path")
                if p:
                    all_paths.append(p if p.endswith("\\") else p + "\\")
            print(f"\n[debug] USB(Get-Disk) vols={sorted(set(all_paths))} ready={sorted({e['path'] for e in ready})}")
        return ready

    wmi_disks = _windows_usb_logical_disks_wmi()
    if wmi_disks is not None:
        ready = []
        for disk in wmi_disks:
            device_id = disk.get("DeviceID")
            if not device_id:
                continue
            path = device_id + "\\"
            if _drive_is_ready(path):
                ready.append({"id": device_id, "path": path})
        if _debug_enabled():
            all_paths = []
            for disk in wmi_disks:
                did = disk.get('DeviceID')
                if did:
                    all_paths.append(did + "\\")
            print(f"\n[debug] USB(WMI) disks={sorted(set(all_paths))} ready={sorted({e['path'] for e in ready})}")
        return ready

    # Last fallback: DRIVE_REMOVABLE letters only (may include card readers)
    ready_paths = _ready_removable_drives()
    return [{"id": p, "path": p} for p in ready_paths]

def _windows_drives_by_type(allowed_types):
    """
    Returns a list of drive roots like ['C:\\\\', 'D:\\\\'] for the given GetDriveType() values.
    """
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    get_logical_drive_strings = kernel32.GetLogicalDriveStringsW
    get_logical_drive_strings.argtypes = [ctypes.c_uint32, ctypes.c_wchar_p]
    get_logical_drive_strings.restype = ctypes.c_uint32

    get_drive_type = kernel32.GetDriveTypeW
    get_drive_type.argtypes = [ctypes.c_wchar_p]
    get_drive_type.restype = ctypes.c_uint32

    length = get_logical_drive_strings(0, None)
    if not length:
        return []

    buffer = ctypes.create_unicode_buffer(length)
    copied = get_logical_drive_strings(length, buffer)
    if not copied:
        return []

    # buffer.value would stop at the first NUL. wstring_at preserves the embedded NULs.
    raw = ctypes.wstring_at(buffer, copied)
    drives = [d for d in raw.split("\x00") if d]

    return [d for d in drives if get_drive_type(d) in set(allowed_types)]

def _windows_removable_drives():
    # DRIVE_REMOVABLE: removable disks (USB flash drive, some card readers, etc.)
    return _windows_drives_by_type({2})

def _windows_candidate_drives():
    # DRIVE_REMOVABLE (2) + DRIVE_FIXED (3). Some external USB HDD/SSD report as FIXED.
    return _windows_drives_by_type({2, 3})

def _drive_is_ready(drive_root):
    try:
        os.listdir(drive_root)
        return True
    except OSError:
        return False

def _ready_removable_drives():
    if platform.system().lower() != "windows":
        return []
    return [d for d in _windows_removable_drives() if _drive_is_ready(d)]

def _ready_candidate_drives():
    if platform.system().lower() != "windows":
        return []
    return [d for d in _windows_candidate_drives() if _drive_is_ready(d)]

def _windows_ready_drive_roots_excluding_system():
    system_drive = (os.environ.get("SystemDrive") or "C:") + "\\"
    return {d for d in _ready_candidate_drives() if d.upper() != system_drive.upper()}

def _windows_drive_roots_excluding_system():
    system_drive = (os.environ.get("SystemDrive") or "C:") + "\\"
    return {d for d in _windows_candidate_drives() if d.upper() != system_drive.upper()}

def _current_usb_mount_paths():
    system = platform.system().lower()
    if system == "windows":
        entries = _windows_ready_usb_entries()
        return sorted({e["path"] for e in entries if e.get("path")})
    if system == "linux":
        return _linux_usb_mountpoints()
    if system == "darwin":
        return _mac_external_mountpoints()
    return []

def _select_drive(drives, *, allow_skip=False, prompt="Select a drive number to scan: "):
    drives = sorted(set(drives))
    if not drives:
        return None
    if len(drives) == 1:
        return drives[0]

    print("\nAvailable drives:")
    for idx, drive in enumerate(drives, start=1):
        print(f"  {idx}) {drive}")

    while True:
        choice = input(prompt).strip()
        if allow_skip and choice == "":
            return None
        try:
            idx = int(choice)
        except ValueError:
            continue
        if 1 <= idx <= len(drives):
            return drives[idx - 1]

def wait_for_usb():
    timeout_s = int(os.environ.get("SAFEUSB_WAIT_TIMEOUT", "15") or "15")
    start_time = time.monotonic()

    print("Searching for USB storage...", flush=True)
    initial_paths = set(_current_usb_mount_paths())
    if _debug_enabled():
        print(f"[debug] initial_paths={sorted(initial_paths)}")

    if initial_paths:
        selected = _select_drive(sorted(initial_paths))
        if selected:
            print(f"USB storage detected: {selected}")
            return selected

    while True:
        time.sleep(1)

        if timeout_s > 0 and (time.monotonic() - start_time) >= timeout_s:
            print(f"\nERROR: USB storage was not detected within {timeout_s} seconds.")
            system = platform.system().lower()
            if system == "windows":
                try:
                    roots = sorted(_windows_drive_roots_excluding_system())
                except Exception:
                    roots = []
                if roots:
                    print(f"Visible drives: {', '.join(roots)}")
                print("Tip: ensure the USB drive appears with a drive letter in File Explorer / Disk Management.")
            elif system == "linux":
                print("Tip: ensure the USB drive is mounted (check /media, /run/media, or `lsblk`).")
            elif system == "darwin":
                print("Tip: ensure the USB drive is mounted (check /Volumes or Disk Utility).")
            print("To wait longer: set SAFEUSB_WAIT_TIMEOUT (e.g. 60). Debug: set SAFEUSB_DEBUG=1.")
            return None

        current_paths = set(_current_usb_mount_paths())
        new_paths = current_paths - initial_paths

        if _debug_enabled() and int(time.monotonic() * 2) % 10 == 0:
            print(f"\n[debug] current_paths={sorted(current_paths)} new_paths={sorted(new_paths)}")

        if new_paths:
            selected = _select_drive(sorted(new_paths))
            if selected:
                print(f"\nUSB storage detected: {selected}")
                return selected

def main():
    # Configure output encoding for Windows consoles.
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    print(BANNER.strip())

    usb_path = wait_for_usb()
    if not usb_path:
        return

    config_path = os.path.join("config", "suspicious_ext.txt")
    log_path = os.path.join("logs", "results.log")
 
    print(f"\n{GREEN}VirusTotal check is optional but highly recommended.")
    print(f"If you don't have an API key, get one at: https://www.virustotal.com/gui/user/loadingh/apikey")
    print(f"Or read README.md for instructions.{RESET}")
    try:
        api_key = input(f"{GREEN}Enter API Key (press Enter to skip online check): {RESET}").strip()
    except EOFError:
        print("\nInput canceled. Exiting.")
        return

    results = scan_directory(usb_path, config_path)
    log_results(results, log_path)

    print("\nScan Results:")
    if results:
        print(f"\nFound {len(results)} suspicious file(s):\n")
        for item in results:
            if api_key:
                verdict = check_virustotal(item["hash"], api_key)
                if "error" in verdict:
                    status = "LOOKUP FAILED"
                elif verdict["malicious"] > 0:
                    status = f"{RED}MALICIOUS (VT){RESET}"
                else:
                    status = f"{GREEN}OK (VT){RESET}"
            else:
                # Mode 2: Local scan conditions
                file_size = os.path.getsize(item["path"])
                if file_size > 20 * 1024 * 1024: # > 20MB
                    status = f"{RED}HIGH RISK (Large Suspicious File){RESET}"
                else:
                    status = f"{RED}FLAGGED (Local Scan){RESET}"

            print(f"{item['path']} - {status}")
    else:
        print("No suspicious files detected.")

    print("\nResults saved to logs/results.log")
    print("Scan finished.\n")
    print(random.choice(TIPS))

if __name__ == "__main__":
    main()
