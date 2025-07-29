import os
import hashlib

def load_extensions(path):
    if not os.path.exists(path):
        print(f"⚠️ Extension config not found: {path}")
        return []
    with open(path, 'r') as file:
        ext_list = [line.strip().lower() for line in file.readlines() if line.strip() and not line.startswith('#')]
    return ext_list

def is_suspicious(file_name, ext_list):
    _, ext = os.path.splitext(file_name)
    return ext.lower() in ext_list

def hash_file_sha256(file_path):
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        print(f"⚠️ Error hashing file {file_path}: {e}")
        return None
