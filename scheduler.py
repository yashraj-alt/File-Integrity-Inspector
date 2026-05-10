"""
scheduler.py — Background auto-scanner for File Integrity Inspector.
Run this file separately to enable fully automated monitoring.
It scans the WATCH_FOLDER every INTERVAL_MINUTES and pops up
a Windows notification if any file has been tampered with.
"""
import schedule
import time
import os
import sys
# ── CONFIGURATION — edit these two lines ───────────────────────────────
WATCH_FOLDER = r'C:\Users\NITREXEE\Desktop\File-Integrity-Inspector-main\mains' # <-- change this
INTERVAL_MINUTES = 60 # how often to scan (in minutes)
# ───────────────────────────────────────────────────────────────────────
# Add project folder to path so we can import integrity_Inspector
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from integrity_Inspector import check
def auto_scan():
 """Run a full integrity scan and alert on any issues."""
 print(f'[{time.strftime("%H:%M:%S")}] Running scheduled scan…')
 result = check(WATCH_FOLDER)
 lines = result.split('\n')
 modified = [l for l in lines if '🚨' in l]
 unknown = [l for l in lines if '❓' in l]
 if modified or unknown:
     summary = f'{len(modified)} modified, {len(unknown)} unknown files detected!'
     print(f'⚠ ALERT: {summary}')
     _notify(summary, '\n'.join(modified + unknown))
 else:
     print(f'✅ All files clean ({len(lines)} checked)')
def _notify(title: str, body: str):
    """Show a Windows desktop toast notification."""
    try:
        from win10toast import ToastNotifier
        ToastNotifier().show_toast(
            f'🚨 Integrity Alert — {title}',
            body[:200], # max 200 chars
            duration=12,
            threaded=True
        )
    except Exception as e:
        print(f'Notification failed: {e}')
 # Run once immediately on startup, then on the schedule
auto_scan()
schedule.every(INTERVAL_MINUTES).minutes.do(auto_scan)
print(f'Scheduler running — scanning every {INTERVAL_MINUTES} minutes.')
print(f'Press Ctrl+C to stop.')
while True:
 schedule.run_pending()
 time.sleep(30)