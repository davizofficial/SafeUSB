import os
from utils.helpers import load_extensions, is_suspicious, hash_file_sha256

# Colors
GREEN = "\033[92m"
RESET = "\033[0m"


def scan_directory(directory_path, ext_path):
    suspicious_files = []

    if not os.path.isdir(directory_path):
        print(f"Directory not accessible: {directory_path}")
        return []

    # Cek apakah file ekstensi tersedia
    if not os.path.exists(ext_path):
        print(f"Extension config not found: {ext_path}")
        return []

    # Load ekstensi yang akan digunakan untuk filtering file mencurigakan
    extensions = load_extensions(ext_path)

    # Telusuri seluruh direktori dan subdirektori
    for root, _, files in os.walk(directory_path):
        for file in files:
            full_path = os.path.join(root, file)

            print(f"{GREEN}Scanning: {full_path}{RESET}")

            # Cek apakah file mencurigakan berdasarkan ekstensi
            if is_suspicious(file, extensions):
                try:
                    file_hash = hash_file_sha256(full_path)
                except Exception as e:
                    print(f"Failed to hash {full_path}: {e}")
                    continue
                suspicious_files.append({
                    "path": full_path,
                    "hash": file_hash
                })

    return suspicious_files
