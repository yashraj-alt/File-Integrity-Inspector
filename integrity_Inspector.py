import os
import sys
import hashlib
import json
import argparse
import hmac
import logging
import fnmatch
from datetime import datetime
from logging.handlers import RotatingFileHandler

# ── Paths ──────────────────────────────────────────────────────────────
_base = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) \
        else os.path.dirname(os.path.abspath(__file__))

APPDATA    = os.environ.get('APPDATA', _base)
APP_DIR    = os.path.join(APPDATA, 'FileIntegrityInspector')
os.makedirs(APP_DIR, exist_ok=True)
HASH_STORE = os.path.join(APP_DIR, 'hashes.enc')
LOG_FILE   = os.path.join(APP_DIR, 'audit.log')

# ── Audit logger ────────────────────────────────────────────────────────
handler = RotatingFileHandler(LOG_FILE, maxBytes=10_000_000, backupCount=5)
handler.setFormatter(logging.Formatter('%(message)s'))
logger = logging.getLogger('fim')
logger.addHandler(handler)
logger.setLevel(logging.INFO)

def audit(event: str, path: str, status: str):
    entry = {
        'timestamp': datetime.utcnow().isoformat() + 'Z',
        'event':  event,
        'path':   path,
        'status': status,
        'host':   os.environ.get('COMPUTERNAME', 'unknown')
    }
    logger.info(json.dumps(entry))

# ── Encryption ──────────────────────────────────────────────────────────
import base64
from cryptography.fernet import Fernet
APP_SECRET = b'FileIntegrityInspector-SecretKey-2025!'
ENC_KEY    = base64.urlsafe_b64encode(hashlib.sha256(APP_SECRET).digest())

# ── Exclusions ──────────────────────────────────────────────────────────
EXCLUDED_EXTENSIONS = {'.log', '.tmp', '.cache', '.lock', '.pyc', '.bak'}
EXCLUDED_FOLDERS    = {'__pycache__', '.git', '.venv', 'node_modules', 'build', 'dist'}

def should_exclude(file_path: str) -> bool:
    parts = file_path.replace('\\', '/').split('/')
    for folder in EXCLUDED_FOLDERS:
        if folder in parts:
            return True
    return os.path.splitext(file_path)[1].lower() in EXCLUDED_EXTENSIONS

# ── Core functions ──────────────────────────────────────────────────────
def compute_hash(file_path):
    sha256 = hashlib.sha256()
    try:
        with open(file_path, 'rb') as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError) as e:
        print(f'⚠️ Skipping {file_path}: {e}')
        return None

def store_hashes(hashes: dict):
    fernet  = Fernet(ENC_KEY)
    payload = json.dumps(hashes).encode()
    sig     = hmac.new(APP_SECRET, payload, hashlib.sha256).digest()
    with open(HASH_STORE, 'wb') as f:
        f.write(sig + fernet.encrypt(payload))

def load_hashes() -> dict:
    if not os.path.exists(HASH_STORE):
        return {}
    try:
        fernet = Fernet(ENC_KEY)
        with open(HASH_STORE, 'rb') as f:
            raw = f.read()
        sig_stored = raw[:32]
        encrypted  = raw[32:]
        decrypted  = fernet.decrypt(encrypted)
        sig_check  = hmac.new(APP_SECRET, decrypted, hashlib.sha256).digest()
        if not hmac.compare_digest(sig_stored, sig_check):
            return {'__TAMPERED__': True}
        return json.loads(decrypted.decode())
    except Exception:
        return {}

def init(path) -> str:
    hashes  = {}
    root    = os.path.abspath(path)
    skipped = 0
    if os.path.isdir(root):
        for dirpath, dirnames, files in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_FOLDERS]
            for file in files:
                abs_path = os.path.join(dirpath, file)
                if should_exclude(abs_path):
                    skipped += 1
                    continue
                rel_path  = os.path.relpath(abs_path, root)
                file_hash = compute_hash(abs_path)
                if file_hash:
                    hashes[rel_path] = file_hash
                    audit('init', rel_path, 'hashed')
    else:
        rel_path  = os.path.basename(path)
        file_hash = compute_hash(path)
        if file_hash:
            hashes[rel_path] = file_hash
            audit('init', rel_path, 'hashed')
    hashes['__root__'] = root
    store_hashes(hashes)
    count = len(hashes) - 1
    return f'✅ Hashes stored successfully. {count} file(s) hashed. {skipped} excluded.'

def compare_file_hash(abs_path: str, rel_path: str, hashes: dict) -> str:
    if not os.path.isfile(abs_path):
        return f'⚠️ Skipping non-file: {rel_path}'
    current_hash = compute_hash(abs_path)
    if not current_hash:
        return f'⚠️ Could not read: {rel_path}'
    stored_hash = hashes.get(rel_path)
    if stored_hash is None:
        audit('scan', rel_path, 'unknown')
        return f'❓ Unknown (not in baseline): {rel_path}'
    elif current_hash != stored_hash:
        audit('scan', rel_path, 'MODIFIED')
        return f'🚨 Modified: {rel_path}'
    else:
        audit('scan', rel_path, 'clean')
        return f'✅ Unmodified: {rel_path}'

def check(path) -> str:
    hashes = load_hashes()
    if hashes.get('__TAMPERED__'):
        return '🚨🚨 CRITICAL: Hash database was tampered with! Re-initialize immediately.'
    root    = hashes.get('__root__', os.path.abspath(path))
    results = []
    scan_path = os.path.abspath(path)
    if os.path.isdir(scan_path):
        for dirpath, dirnames, files in os.walk(scan_path):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_FOLDERS]
            for file in files:
                abs_path = os.path.join(dirpath, file)
                if should_exclude(abs_path):
                    continue
                rel_path = os.path.relpath(abs_path, root)
                results.append(compare_file_hash(abs_path, rel_path, hashes))
    else:
        rel_path = os.path.relpath(scan_path, root)
        results.append(compare_file_hash(scan_path, rel_path, hashes))
    if not results:
        return '⚠ No files found. Click Initialize first.'
    return '\n'.join(results)

def update(path) -> str:
    hashes  = load_hashes()
    root    = hashes.get('__root__', os.path.abspath(path))
    updated = 0
    if os.path.isdir(path):
        for dirpath, dirnames, files in os.walk(path):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_FOLDERS]
            for file in files:
                abs_path = os.path.join(dirpath, file)
                if should_exclude(abs_path):
                    continue
                rel_path  = os.path.relpath(abs_path, root)
                file_hash = compute_hash(abs_path)
                if file_hash:
                    hashes[rel_path] = file_hash
                    audit('update', rel_path, 'rebaselined')
                    updated += 1
    else:
        rel_path  = os.path.relpath(path, root)
        file_hash = compute_hash(path)
        if file_hash:
            hashes[rel_path] = file_hash
            audit('update', rel_path, 'rebaselined')
            updated += 1
    store_hashes(hashes)
    return f'🔄 Hash updated successfully. {updated} file(s) re-baselined.'

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='File Integrity Inspector')
    parser.add_argument('command', choices=['init', 'check', 'update'])
    parser.add_argument('path')
    args = parser.parse_args()
    if args.command == 'init':   print(init(args.path))
    elif args.command == 'check': print(check(args.path))
    elif args.command == 'update': print(update(args.path))