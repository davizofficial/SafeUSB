<h1 align="center">SafeUSB - USB Removable Storage Scanner</h1>
<p align="center">
  A lightweight, cross-platform USB storage scanner built with Rust and <code>egui</code>.<br>
  Scan removable drives for risky file extensions and verify SHA-256 hashes with VirusTotal.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2021-orange?style=flat-square">
  <img src="https://img.shields.io/badge/GUI-egui%20%2F%20eframe-blue?style=flat-square">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-green?style=flat-square">
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square">
</p>

---

## Overview

SafeUSB helps users inspect removable USB drives before opening any files. It detects connected external USB drives, scans for configurable risky file extensions, computes SHA-256 hashes locally, and optionally checks those hashes against the VirusTotal API without ever uploading file contents or executing any file.

---

## Screenshots

Place your UI screenshots in `docs/images/`:

### Scan Tab
![SafeUSB Scan UI](docs/images/ui-scan.png)

### API & Security Guide Tab
![SafeUSB Guide UI](docs/images/ui-guide.png)

---

## Features & How Each Control Works

### 1. Header & Privilege Status
* **Administrator / Standard User Badge**: Shows whether SafeUSB is running with elevated privileges (`IsUserAnAdmin` on Windows, `geteuid() == 0` on Linux/macOS).
* **Restart as Administrator** *(Windows only)*: Relaunches SafeUSB with a Windows UAC elevation prompt so restricted folders on removable drives can be read.

### 2. Scan Mode & VirusTotal API Key
* **VirusTotal + local checks**: Scans files for risky extensions and sends only their **SHA-256 hashes** to VirusTotal for reputation lookup.
* **Local Scan Only**: Runs offline using extension heuristics (`config/suspicious_ext.txt`) without making any network requests.
* **API Key Input & Show Checkbox**: Masks the API key by default; checking **Show** reveals the text.
* **Validate API Key**: Tests the key in the background against VirusTotal (`/api/v3/users/{key}`). Once validated, **Automatically scan connected USB drives** is activated.
* **Remember Key**: Saves the API key locally in `settings.json`. On Windows it is encrypted using **Windows DPAPI** (`CryptProtectData`); on Linux and macOS the file is stored with `0600` permissions.
* **Forget Key**: Deletes the saved `settings.json` and clears the key from memory.
* **API Guide**: Opens the **API & Security Guide** tab.

### 3. Drive Selection & Monitoring Controls
* **Drive / folder Dropdown**: Lists ready external USB drives detected automatically every 2 seconds (via PowerShell/WMI/`GetDriveTypeW` on Windows, `/proc/mounts` + `/sys/class/block` on Linux, and `diskutil` on macOS).
* **Browse**: Opens the native OS folder picker to scan any drive or directory manually.
* **Start Scan**: Queues a background scan on the selected path so the UI stays responsive.
* **Cancel Scans & Queue**: Stops active directory traversal, SHA-256 hashing, and pending VirusTotal lookups.
* **Pause / Resume Monitoring**: Temporarily pauses background USB detection without cancelling running scans.
* **Automatically scan connected USB drives**: Automatically queues currently attached USB drives and any newly inserted USB drives. Disconnecting a drive cancels its active scan.

### 4. Results Table & Logs
* **Results Table**: Displays `File Path`, `Result`, and `Details` with color-coded severity (red for `MALICIOUS (VT)`, orange for `SUSPICIOUS (VT)`, amber for `RISKY - extension` / `VT UNVERIFIED` / `UNREADABLE`, green for `VT NO DETECTIONS`). Retains the latest 3,000 rows in memory.
* **Clear Table**: Clears the visible UI table without deleting the log file on disk.

---

## How to Get a VirusTotal API Key

1. Open [VirusTotal registration](https://www.virustotal.com/gui/join-us) and create an account.
2. Verify your email address if prompted, then [sign in](https://www.virustotal.com/gui/sign-in).
3. Click your profile avatar in the top-right corner and select **API key**.
4. Copy your personal API key (do not copy a profile URL).
5. Paste the key into SafeUSB and click **Validate API Key**.
6. Wait for **API key validated** before scanning.

### Rate Limits & Privacy
* File contents are **never uploaded**; only SHA-256 hashes of files matching `config/suspicious_ext.txt` are queried.
* Requests (including validation) are spaced **16 seconds apart** to respect VirusTotal Public API limits.
* Results are cached per session. Authentication (`401`/`403`) or quota (`429`) errors stop online lookups for that session until fixed and re-validated.
* API keys are never written to scan logs or exposed in error messages.

---

## Building from Source

### Prerequisites
* [Rust toolchain](https://rustup.rs/) (`rustc` + `cargo`)
* On Linux, install `egui` / windowing system development packages:
  ```bash
  sudo apt-get install -y libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libgl1-mesa-dev libwayland-dev pkg-config
  ```

### Run & Test Locally
```bash
cargo test
cargo run --release
```

### Cross-Compile with `cross-rs/cross`
A [Cross.toml](Cross.toml) configuration is included for Linux and Windows targets:
```bash
cross build --release --target x86_64-pc-windows-gnu
cross build --release --target x86_64-unknown-linux-gnu
```

### Automated Multi-Platform Builds (GitHub Actions)
Push a version tag (e.g. `v0.1.0`) or trigger **Release Build** manually in GitHub Actions ([.github/workflows/release.yml](.github/workflows/release.yml)) to build:
* **Windows**: `SafeUSB-windows-x86_64.exe`
* **Linux**: `SafeUSB-linux-x86_64`, `.deb`, `.AppImage`, and `.flatpak` (using [flatpak/io.github.davizofficial.SafeUSB.yml](flatpak/io.github.davizofficial.SafeUSB.yml))
* **macOS**: `SafeUSB-macos-universal.dmg` (Intel + Apple Silicon)

---

## Customization

Edit [config/suspicious_ext.txt](config/suspicious_ext.txt) to add or remove flagged extensions (one per line, `#` for comments):
```text
.exe
.bat
.cmd
.pif
.js
.vbs
.scr
```
SafeUSB embeds `config/suspicious_ext.txt` at compile time and also checks for a `config/suspicious_ext.txt` file next to the executable or working directory at runtime.

---

## Logging Paths

GUI findings, warnings, and scan summaries are appended as JSON Lines (`.jsonl`) to:
* **Windows**: `%LOCALAPPDATA%\SafeUSB\logs\gui-results.jsonl`
* **Linux**: `$XDG_STATE_HOME/SafeUSB/logs/gui-results.jsonl` (defaults to `~/.local/state/SafeUSB/logs/gui-results.jsonl`)
* **macOS**: `~/Library/Logs/SafeUSB/gui-results.jsonl`

---

## Security Scope & Limitations

* Risky extensions are heuristics, not proof of malware. Files without configured extensions are not sent to VirusTotal.
* **Unknown hashes, failed lookups, and zero detections do not guarantee a file is safe.**
* SafeUSB does **not** lock USB files, block execution, quarantine malware, or terminate processes.
* Keep your OS real-time antivirus enabled and disable AutoPlay.
* Symbolic links and Windows junctions/reparse points are skipped during traversal.
* Hardware-level attacks such as **BadUSB** (devices impersonating keyboards) are outside this scanner's scope.

---

## License

Licensed under the MIT License. See [LICENSE](LICENSE) for details.
