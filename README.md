<h1 align="center">SafeUSB - USB Removable Storage Scanner</h1>
<p align="center">
  A lightweight terminal-based security tool for Windows, Linux, and macOS. <br>
  Scan removable drives for suspicious files and verify with VirusTotal.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9%2B-success?style=flat-square">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-blue?style=flat-square">
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square">
</p>

---

## Overview

SafeUSB helps users detect potentially malicious files on removable drives before they are opened. It scans for risky extensions, checks file hashes via VirusTotal, and logs every result with clear status and security tips. Designed for clarity and ease of use - no prior coding experience required.

---

## Features

- Real-time removable drive detection  
- Scans for suspicious file extensions (customizable)  
- **VirusTotal API Integration**: Hash-based malware detection  
- **Local Scan Fallback**: Performs scans even without an API key (flags suspicious extensions and large files)
- **Color-Coded Terminal**: Green for scanning, Red for suspicious detections
- Log file creation with timestamps  
- Randomized security tips after each scan

---

## Installation & Setup

### Step 1: Install Python

1. Download from [python.org](https://www.python.org/downloads/windows)
2. Run the installer and **check “Add Python to PATH”** before installing
3. After installation, confirm:
   ```bash
   python --version
   ```

---

### Step 2: Get SafeUSB

#### Option A: Using Git
```bash
git clone https://github.com/davizofficial/safeusb.git
cd safeusb
```

#### Option B: Manual Download
- Visit the GitHub repo and click **Code → Download ZIP**
- Extract the folder anywhere (e.g., Desktop)
- Open the extracted folder in File Explorer

---

### Step 3: Install Requirements

Inside the project folder:
1. Hold `Shift` and right-click → "Open Command Window here"
2. Run:
   ```bash
   pip install -r requirements.txt
   ```
   If needed:
   ```bash
   python -m pip install -r requirements.txt
   ```

---

### Step 4: Get Your VirusTotal API Key (Optional)

To enable advanced file verification:
1. Go to [https://www.virustotal.com/](https://www.virustotal.com/)
2. Create an account → Visit [API Key Profile](https://www.virustotal.com/gui/user/loadingh/apikey) → Copy Public API Key
3. Save the key somewhere — you'll need it when scanning, or simply press Enter to skip and use **Local Scan Mode**.

---

### Step 5: Run SafeUSB

To start scanning:
```bash
python main.py
```

Follow the on-screen instructions:
- Plug in your USB flash drive
- SafeUSB will detect and scan it
- Enter your VirusTotal API key (optional)
- Results will show in terminal with color coding:
    - **Green**: Normal activity
    - **Red**: Suspicious/Malicious findings
- Results are saved to:
  ```
  logs/results.log
  ```

---

## Customization

### Suspicious Extensions

Edit:
```
config/suspicious_ext.txt
```

Sample extensions:
```
.exe
.bat
.scr
.cmd
```

Add or remove entries to adjust what file types are flagged.

---

## Logging

Every scan is logged in:
```
logs/results.log
```

Includes:
- Timestamp  
- File path  
- SHA256 hash  
- VirusTotal verdict or Local Scan status

---

## USB Safety Tips

At the end of each scan, SafeUSB displays a random tip to promote safer handling of removable media.

---

## License

Licensed under the MIT License.  
See the [LICENSE](LICENSE) file for details.

---

## Author

**Daviz Arva** — Developer passionate about cybersecurity and clean terminal UX.  
Project maintained on [GitHub](https://github.com/davizofficial/safeusb)
