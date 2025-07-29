import os
import time
import psutil
import random
from tqdm import tqdm
from colorama import Fore, init
from scanner.scan import scan_directory
from utils.virustotal import check_virustotal
from datetime import datetime

# Inisialisasi colorama
init(autoreset=True)

# ANSI warna
GREEN = "\033[92m"
RED = "\033[91m"
RESET = "\033[0m"

TIPS = [
    "💡 Tip: Always eject your USB safely to avoid corruption.",
    "💡 Tip: Don't run unknown .exe files from USB drives.",
    "💡 Tip: Update your antivirus regularly.",
    "💡 Tip: Never trust files with double extensions (e.g., file.txt.exe).",
    "💡 Tip: Scan before opening any file from removable media."
]

BANNER = """
╔══════════════════════════════════════════════════════╗
║             🔒 SAFEUSB — Flash Drive Scanner         ║
║       Scans USB devices for suspicious files         ║
║                  Coded by Daviz Arva                 ║
╚══════════════════════════════════════════════════════╝
"""

def colored_banner(banner_text):
    colors = [Fore.RED, Fore.GREEN, Fore.YELLOW, Fore.CYAN, Fore.MAGENTA]
    return ''.join([random.choice(colors) + char for char in banner_text])

def log_results(results, log_path):
    with open(log_path, 'a') as log_file:
        log_file.write(f"\n--- Scan at {datetime.now()} ---\n")
        if results:
            for item in results:
                log_file.write(f"[!] {item['path']} | SHA256: {item['hash']}\n")
        else:
            log_file.write("No suspicious files found.\n")

def wait_for_usb():
    spinner = ['|', '/', '-', '\\']
    print("🔄 Waiting for a flash drive to be connected...", end="", flush=True)
    initial_drives = set(d.device for d in psutil.disk_partitions())

    while True:
        time.sleep(0.2)
        print(f"\r🔄 Waiting for USB {spinner[int(time.time() * 5) % len(spinner)]}", end="", flush=True)
        current_drives = set(d.device for d in psutil.disk_partitions())
        new_drives = current_drives - initial_drives
        if new_drives:
            usb_drive = next(iter(new_drives))
            mount_point = next((d.mountpoint for d in psutil.disk_partitions() if d.device == usb_drive), None)
            if mount_point:
                print(f"\n✅ Flash drive detected: {usb_drive}")
                return mount_point
            else:
                print("⚠️ Unable to find mount point.")
                return None

def main():
    print(colored_banner(BANNER))

    usb_path = wait_for_usb()
    if not usb_path:
        return

    config_path = os.path.join("config", "suspicious_ext.txt")
    log_path = os.path.join("logs", "results.log")

    api_key = input("\n🔑 Enter your VirusTotal Public API Key: ").strip()
    if not api_key:
        print("⚠️ API Key is required. Exiting.")
        return

    results = scan_directory(usb_path, config_path)
    log_results(results, log_path)

    print("\n📄 Scan Results:")
    if results:
        print(f"\n⚠️ Found {len(results)} suspicious file(s):\n")
        for item in tqdm(results, desc="🔍 Checking with VirusTotal", unit="file"):
            verdict = check_virustotal(item["hash"], api_key)
            if "error" in verdict:
                status = f"{RED}- MALICIOUS! (lookup failed){RESET}"
            elif verdict["malicious"] > 0:
                status = f"{RED}- MALICIOUS!{RESET}"
            else:
                status = f"{GREEN}- OK!{RESET}"

            print(f"{item['path']} {status}")
            time.sleep(0.5)
    else:
        print("✅ No suspicious files detected.")

    print("\n📝 Results saved to logs/results.log")
    print("👋 Scan finished. Returning to terminal.\n")
    print("\n🧠 " + random.choice(TIPS))

if __name__ == "__main__":
    main()
