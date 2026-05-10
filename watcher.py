"""
watcher.py — Real-time file system monitor.
Triggers an integrity check the moment any file in WATCH_FOLDER changes.
Run this alongside or instead of scheduler.py for instant detection.
"""
import sys
import os
import time
# ── CONFIGURATION — edit this line ─────────────────────────────────────
WATCH_FOLDER = r'C:\Users\NITREXEE\Desktop\File-Integrity-Inspector-main\mains' # <-- change this
# ───────────────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from integrity_Inspector import compare_file_hash, load_hashes, audit, APP_DIR
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
class TamperHandler(FileSystemEventHandler):
    def __init__(self):
        self.hashes = load_hashes()
        self.root = self.hashes.get('__root__', WATCH_FOLDER)
    def _check_file(self, path):
        """Check a single file the moment it changes."""
        if not os.path.isfile(path):
            return
        rel_path = os.path.relpath(path, self.root)
        result = compare_file_hash(path, rel_path, self.hashes)
        timestamp = time.strftime('%H:%M:%S')
        print(f'[{timestamp}] {result}')
        if '🚨' in result or '❓' in result:
            _notify(result)
    def on_modified(self, event):
        if not event.is_directory:
            self._check_file(event.src_path)
    def on_created(self, event):
        if not event.is_directory:
            self._check_file(event.src_path)
def _notify(message: str):
    try:
        from win10toast import ToastNotifier
        ToastNotifier().show_toast(
            '🚨 File Changed!',
            message[:200],
            duration=10,
            threaded=True,
        )
    except Exception:
        pass

print(f'Watching: {WATCH_FOLDER}')
print('Press Ctrl+C to stop.')
observer = Observer()
observer.schedule(TamperHandler(), path=WATCH_FOLDER, recursive=True)
observer.start()
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    observer.stop()
observer.join()