from integrity_Inspector import init, check, update
import customtkinter as ctk
from tkinter import filedialog, messagebox
import tkinter as tk
from datetime import datetime
import threading
import time
import os

# Try to import LOG_FILE — works if integrity_Inspector.py is upgraded, silent if not
try:
    from integrity_Inspector import LOG_FILE
except ImportError:
    LOG_FILE = ""

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BG      = "#0d0f1a"; PANEL  = "#13162a"; CARD   = "#1a1e35"
BORDER  = "#252a45"; ACCENT = "#00e5ff"; ACCENT2= "#7c3aed"
GREEN   = "#00d48a"; RED    = "#ff4757"; YELLOW = "#ffd32a"
TEXT    = "#cdd6f4"; MUTED  = "#6272a4"; WHITE  = "#ffffff"

# ── Global state ────────────────────────────────────────────────────────
folder_path    = ""
stat_total     = 0
stat_clean     = 0
stat_modified  = 0
stat_unknown   = 0

_watcher_running   = False
_scheduler_running = False
_watcher_thread    = None
_scheduler_thread  = None

# ── App window ──────────────────────────────────────────────────────────
app = ctk.CTk()
app.geometry("1280x860")
app.minsize(1100, 750)
app.title("File Integrity Inspector")
app.configure(fg_color=BG)

# ── Shield graphic ──────────────────────────────────────────────────────
def draw_shield(canvas, cx, cy, size, color, inner_color):
    s = size
    pts = [cx, cy-s, cx+s*.7, cy-s*.4, cx+s*.7, cy+s*.2,
           cx, cy+s, cx-s*.7, cy+s*.2, cx-s*.7, cy-s*.4]
    canvas.create_polygon(pts, fill=color, outline=ACCENT, width=2, smooth=True)
    canvas.create_rectangle(cx-s*.22, cy-s*.05, cx+s*.22, cy+s*.35, fill=inner_color, outline="")
    canvas.create_arc(cx-s*.22, cy-s*.38, cx+s*.22, cy+s*.1,
                      start=0, extent=180, outline=inner_color, width=int(s*.12), style="arc")
    canvas.create_oval(cx-s*.07, cy+s*.05, cx+s*.07, cy+s*.20, fill=color, outline="")

def make_stat_card(parent, label, accent):
    card = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=10)
    card.pack(fill="x", pady=5)
    ctk.CTkFrame(card, fg_color=accent, width=4, corner_radius=2).pack(
        side="left", fill="y", padx=(10, 0), pady=10)
    inner = ctk.CTkFrame(card, fg_color="transparent")
    inner.pack(side="left", padx=12, pady=10)
    val = ctk.CTkLabel(inner, text="0", font=("Courier New", 26, "bold"), text_color=accent)
    val.pack(anchor="w")
    ctk.CTkLabel(inner, text=label, font=("Segoe UI", 11), text_color=MUTED).pack(anchor="w")
    return val

def update_stats():
    lbl_total.configure(text=str(stat_total))
    lbl_clean.configure(text=str(stat_clean))
    lbl_modified.configure(text=str(stat_modified))
    lbl_unknown.configure(text=str(stat_unknown))

# ── Log helpers ─────────────────────────────────────────────────────────
def log(msg, tag="info"):
    ts = datetime.now().strftime("%H:%M:%S")
    status_box.configure(state="normal")
    status_box.insert("end", f"[{ts}]  ", "timestamp")
    status_box.insert("end", msg + "\n", tag)
    status_box.see("end")
    status_box.configure(state="disabled")

def log_divider(label=""):
    status_box.configure(state="normal")
    line = f"{'─'*6}  {label}  {'─'*6}\n" if label else "─"*26+"\n"
    status_box.insert("end", "\n" + line, "divider")
    status_box.configure(state="disabled")

def log_summary():
    status_box.configure(state="normal")
    status_box.insert("end",
        f"\n  📊  Total: {stat_total}  │  ✅ Clean: {stat_clean}  │  "
        f"🚨 Modified: {stat_modified}  │  ❓ Unknown: {stat_unknown}\n\n", "summary")
    status_box.see("end")
    status_box.configure(state="disabled")

def clear_log():
    status_box.configure(state="normal")
    status_box.delete("1.0", "end")
    status_box.configure(state="disabled")
    log("Log cleared.", "muted")

# ── Safe GUI updater (call from any thread) ─────────────────────────────
def gui_log(msg, tag="info"):
    """Thread-safe log — can be called from background threads."""
    app.after(0, lambda: log(msg, tag))

def gui_alert(title, msg):
    """Thread-safe popup alert."""
    app.after(0, lambda: messagebox.showwarning(title, msg))

def gui_toast(msg):
    """Try Windows toast notification, fall back silently."""
    try:
        from win10toast import ToastNotifier
        ToastNotifier().show_toast(
            "🚨 File Integrity Alert",
            msg[:200],
            duration=10,
            threaded=True
        )
    except Exception:
        pass  # toast is optional — log already shows the alert

# ── Main actions ────────────────────────────────────────────────────────
def browse_folder():
    global folder_path
    folder_path = filedialog.askdirectory()
    if folder_path:
        short = folder_path if len(folder_path) < 62 else "…" + folder_path[-59:]
        folder_label.configure(text=short, text_color=TEXT)
        log(f"Folder selected: {folder_path}", "info")

def initialize_hashes():
    global stat_total, stat_clean, stat_modified, stat_unknown
    if not folder_path:
        log("⚠  Please select a folder first.", "warn")
        return
    log_divider("INITIALIZE")
    btn_init.configure(state="disabled", text="⏳ Initializing…")

    def _work():
        result = init(folder_path)
        total  = sum(len(f) for _, _, f in os.walk(folder_path))
        app.after(0, lambda: _init_done(result, total))

    threading.Thread(target=_work, daemon=True).start()

def _init_done(result, total):
    global stat_total, stat_clean, stat_modified, stat_unknown
    stat_total = total
    stat_clean = stat_modified = stat_unknown = 0
    update_stats()
    log(result, "success")
    log(f"Hashed {stat_total} file(s) in: {folder_path}", "info")
    btn_init.configure(state="normal", text="⚡  Initialize")

def scan_files():
    if not folder_path:
        log("⚠  Please select a folder first.", "warn")
        return
    log_divider("SCAN")
    btn_scan.configure(state="disabled", text="⏳ Scanning…")

    def _work():
        raw = check(folder_path)
        app.after(0, lambda: _scan_done(raw))

    threading.Thread(target=_work, daemon=True).start()

def _scan_done(raw):
    global stat_total, stat_clean, stat_modified, stat_unknown
    btn_scan.configure(state="normal", text="🔍  Scan Files")
    if not raw:
        log("No results returned.", "warn")
        return
    if raw.startswith("🚨🚨 CRITICAL"):
        log(raw, "danger")
        messagebox.showerror("⛔ SECURITY ALERT", raw)
        return
    if raw.startswith("⚠"):
        log(raw, "warn")
        return
    stat_clean = stat_modified = stat_unknown = 0
    for line in raw.strip().split("\n"):
        if "✅" in line:
            stat_clean += 1;    log(line, "success")
        elif "🚨" in line:
            stat_modified += 1; log(line, "danger")
        elif "❓" in line:
            stat_unknown += 1;  log(line, "warn")
        else:
            log(line, "info")
    stat_total = stat_clean + stat_modified + stat_unknown
    update_stats()
    log_summary()
    if stat_modified > 0:
        messagebox.showwarning("⚠ Tampering Detected",
            f"{stat_modified} file(s) were modified!\nCheck the activity log for details.")

def update_hashes():
    if not folder_path:
        log("⚠  Please select a folder first.", "warn")
        return
    log_divider("UPDATE")
    btn_update.configure(state="disabled", text="⏳ Updating…")

    def _work():
        result = update(folder_path)
        app.after(0, lambda: _update_done(result))

    threading.Thread(target=_work, daemon=True).start()

def _update_done(result):
    log(result, "success")
    btn_update.configure(state="normal", text="🔄  Update Hashes")

def open_audit_log():
    if LOG_FILE and os.path.exists(LOG_FILE):
        os.startfile(LOG_FILE)
    elif LOG_FILE:
        log("No audit log yet — run a scan first.", "warn")
    else:
        log("Audit log not available (integrity_Inspector.py needs upgrading).", "warn")

# ── WATCHER ─────────────────────────────────────────────────────────────
def start_watcher():
    global _watcher_running, _watcher_thread

    if not folder_path:
        log("⚠  Please select a folder first, then start the watcher.", "warn")
        return

    if _watcher_running:
        log("👁  Watcher is already running.", "muted")
        return

    # Check watchdog is installed before starting
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
    except ImportError:
        log("❌ 'watchdog' package not installed.", "danger")
        log("   Run this in CMD:  pip install watchdog", "warn")
        return

    _watcher_running = True
    btn_watcher.configure(
        text="⏹  Stop Watcher",
        fg_color="#7f1d1d",
        hover_color="#991b1b",
        command=stop_watcher
    )
    log_divider("WATCHER")
    log(f"👁  Real-time watcher STARTED", "success")
    log(f"    Monitoring: {folder_path}", "info")
    log("    Any file change will trigger an instant alert.", "muted")

    def _run():
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler

        class TamperHandler(FileSystemEventHandler):
            def __init__(self):
                self._reload_hashes()

            def _reload_hashes(self):
                try:
                    from integrity_Inspector import load_hashes
                    self.hashes = load_hashes()
                    self.root   = self.hashes.get("__root__", folder_path)
                except Exception:
                    # Fallback for old integrity_Inspector.py
                    import json
                    store = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hashes.json")
                    if os.path.exists(store):
                        with open(store) as f:
                            self.hashes = json.load(f)
                    else:
                        self.hashes = {}
                    self.root = folder_path

            def _check_file(self, path):
                if not os.path.isfile(path):
                    return
                # Try upgraded compare_file_hash first, fall back to basic hash compare
                try:
                    from integrity_Inspector import compare_file_hash
                    rel    = os.path.relpath(path, self.root)
                    result = compare_file_hash(path, rel, self.hashes)
                except TypeError:
                    # Old integrity_Inspector.py — 2-argument version
                    from integrity_Inspector import compare_file_hash
                    result = compare_file_hash(path, self.hashes)

                filename = os.path.basename(path)

                if "🚨" in result:
                    gui_log(f"🚨 [WATCHER] MODIFIED: {filename}", "danger")
                    gui_alert("🚨 File Tampered!", f"MODIFIED: {filename}\n\nFull path:\n{path}")
                    gui_toast(f"MODIFIED: {filename}")
                elif "❓" in result:
                    gui_log(f"❓ [WATCHER] NEW FILE: {filename}", "warn")
                    gui_alert("❓ New File Detected!", f"Unknown file added:\n{filename}\n\nFull path:\n{path}")
                    gui_toast(f"New file: {filename}")
                else:
                    gui_log(f"✅ [WATCHER] Clean: {filename}", "success")

            def on_modified(self, event):
                if not event.is_directory:
                    self._check_file(event.src_path)

            def on_created(self, event):
                if not event.is_directory:
                    gui_log(f"📂 [WATCHER] New file created: {os.path.basename(event.src_path)}", "warn")
                    self._check_file(event.src_path)

            def on_deleted(self, event):
                if not event.is_directory:
                    fname = os.path.basename(event.src_path)
                    gui_log(f"🗑 [WATCHER] File DELETED: {fname}", "danger")
                    gui_alert("🗑 File Deleted!", f"A monitored file was deleted:\n{fname}\n\nFull path:\n{event.src_path}")
                    gui_toast(f"DELETED: {fname}")

        handler  = TamperHandler()
        observer = Observer()
        observer.schedule(handler, path=folder_path, recursive=True)
        observer.start()

        gui_log("👁  Watcher is active and listening for changes…", "muted")

        while _watcher_running:
            time.sleep(1)

        observer.stop()
        observer.join()
        gui_log("👁  Watcher stopped.", "muted")

    _watcher_thread = threading.Thread(target=_run, daemon=True)
    _watcher_thread.start()

def stop_watcher():
    global _watcher_running
    _watcher_running = False
    btn_watcher.configure(
        text="👁  Start Watcher",
        fg_color="#065f46",
        hover_color="#047857",
        command=start_watcher
    )
    log("👁  Watcher stopped.", "muted")

# ── SCHEDULER ───────────────────────────────────────────────────────────
def start_scheduler():
    global _scheduler_running, _scheduler_thread

    if not folder_path:
        log("⚠  Please select a folder first, then start the scheduler.", "warn")
        return

    if _scheduler_running:
        log("⏰  Scheduler is already running.", "muted")
        return

    try:
        minutes = int(interval_entry.get())
        if minutes < 1:
            raise ValueError
    except ValueError:
        log("⚠  Please enter a valid number of minutes (minimum 1).", "warn")
        return

    # Check schedule is installed
    try:
        import schedule
    except ImportError:
        log("❌ 'schedule' package not installed.", "danger")
        log("   Run this in CMD:  pip install schedule", "warn")
        return

    _scheduler_running = True
    btn_scheduler.configure(
        text="⏹  Stop Scheduler",
        fg_color="#7f1d1d",
        hover_color="#991b1b",
        command=stop_scheduler
    )
    log_divider("SCHEDULER")
    log(f"⏰  Scheduled auto-scan STARTED", "success")
    log(f"    Scanning every {minutes} minute(s)", "info")
    log(f"    Monitoring: {folder_path}", "info")
    log("    Running first scan now…", "muted")

    def _run():
        import schedule as sch

        def job():
            if not _scheduler_running:
                return
            gui_log("⏰  [SCHEDULER] Running scheduled scan…", "info")
            raw      = check(folder_path)
            lines    = [l for l in raw.strip().split("\n") if l.strip()]
            modified = [l for l in lines if "🚨" in l]
            unknown  = [l for l in lines if "❓" in l]
            clean    = [l for l in lines if "✅" in l]

            if modified or unknown:
                for m in modified:
                    gui_log(f"🚨 [SCHEDULER] {m}", "danger")
                for u in unknown:
                    gui_log(f"❓ [SCHEDULER] {u}", "warn")
                summary = f"{len(modified)} modified, {len(unknown)} unknown file(s) detected!"
                gui_log(f"⚠  [SCHEDULER] {summary}", "danger")
                gui_alert("⏰ Scheduled Scan — Issues Found!", summary + "\n\nCheck the activity log for full details.")
                gui_toast(summary)
            else:
                gui_log(f"✅ [SCHEDULER] All {len(clean)} file(s) clean — no tampering detected.", "success")

        # Run immediately on start
        job()
        sch.every(minutes).minutes.do(job)

        while _scheduler_running:
            sch.run_pending()
            time.sleep(5)

        sch.clear()

    _scheduler_thread = threading.Thread(target=_run, daemon=True)
    _scheduler_thread.start()

def stop_scheduler():
    global _scheduler_running
    _scheduler_running = False
    btn_scheduler.configure(
        text="⏰  Start Scheduler",
        fg_color="#1d4ed8",
        hover_color="#1e40af",
        command=start_scheduler
    )
    log("⏰  Scheduler stopped.", "muted")

# ══════════════════════════════════════════════════════════════════════════
#  SIDEBAR
# ══════════════════════════════════════════════════════════════════════════
sidebar = ctk.CTkFrame(app, fg_color=PANEL, width=240, corner_radius=0)
sidebar.pack(side="left", fill="y")
sidebar.pack_propagate(False)

shield_canvas = tk.Canvas(sidebar, width=240, height=155, bg=PANEL, highlightthickness=0)
shield_canvas.pack(pady=(22, 4))
draw_shield(shield_canvas, 120, 78, 50, ACCENT2, ACCENT)

ctk.CTkLabel(sidebar, text="INTEGRITY",  font=("Courier New", 17, "bold"), text_color=ACCENT).pack()
ctk.CTkLabel(sidebar, text="INSPECTOR",  font=("Courier New", 11),         text_color=MUTED).pack(pady=(0, 16))
ctk.CTkFrame(sidebar, fg_color=BORDER, height=1).pack(fill="x", padx=20, pady=4)
ctk.CTkLabel(sidebar, text="LAST SCAN STATS", font=("Segoe UI", 10, "bold"), text_color=MUTED).pack(pady=(12, 4))

stat_area = ctk.CTkFrame(sidebar, fg_color="transparent")
stat_area.pack(fill="x", padx=16)
lbl_total    = make_stat_card(stat_area, "Files Scanned", ACCENT)
lbl_clean    = make_stat_card(stat_area, "Clean",         GREEN)
lbl_modified = make_stat_card(stat_area, "Modified",      RED)
lbl_unknown  = make_stat_card(stat_area, "Unknown",       YELLOW)

ctk.CTkLabel(sidebar, text="SHA-256  •  v2.0", font=("Segoe UI", 10),
             text_color=MUTED).pack(side="bottom", pady=14)

# ══════════════════════════════════════════════════════════════════════════
#  MAIN PANEL
# ══════════════════════════════════════════════════════════════════════════
main = ctk.CTkFrame(app, fg_color=BG, corner_radius=0)
main.pack(side="left", fill="both", expand=True)

topbar = ctk.CTkFrame(main, fg_color=PANEL, height=60, corner_radius=0)
topbar.pack(fill="x")
topbar.pack_propagate(False)
ctk.CTkLabel(topbar, text="File Integrity Inspector",
             font=("Segoe UI", 20, "bold"), text_color=WHITE).pack(side="left", padx=24, pady=16)
ctk.CTkLabel(topbar, text="Monitor  •  Detect  •  Protect",
             font=("Segoe UI", 11), text_color=MUTED).pack(side="left", padx=4, pady=20)

body = ctk.CTkFrame(main, fg_color="transparent")
body.pack(fill="both", expand=True, padx=28, pady=20)

# ── Folder card ─────────────────────────────────────────────────────────
folder_card = ctk.CTkFrame(body, fg_color=CARD, corner_radius=10)
folder_card.pack(fill="x", pady=(0, 12))
ctk.CTkLabel(folder_card, text="  TARGET FOLDER",
             font=("Segoe UI", 10, "bold"), text_color=MUTED).pack(anchor="w", padx=16, pady=(10, 2))
folder_row = ctk.CTkFrame(folder_card, fg_color="transparent")
folder_row.pack(fill="x", padx=16, pady=(0, 12))
folder_label = ctk.CTkLabel(folder_row,
                              text="No folder selected — click Browse to begin",
                              font=("Segoe UI", 13), text_color=MUTED, anchor="w")
folder_label.pack(side="left", fill="x", expand=True)
ctk.CTkButton(folder_row, text="Browse…", width=110, height=34,
              font=("Segoe UI", 13, "bold"), fg_color=ACCENT, hover_color="#00b8cc",
              text_color="#0a0a14", corner_radius=8, command=browse_folder).pack(side="right")

# ── Action buttons ───────────────────────────────────────────────────────
btn_row = ctk.CTkFrame(body, fg_color="transparent")
btn_row.pack(fill="x", pady=(0, 10))
BTN = dict(height=42, font=("Segoe UI", 13, "bold"), corner_radius=9)

btn_init = ctk.CTkButton(btn_row, text="⚡  Initialize",
    fg_color="#1d4ed8", hover_color="#1e40af", command=initialize_hashes, **BTN)
btn_init.pack(side="left", expand=True, fill="x", padx=(0, 6))

btn_scan = ctk.CTkButton(btn_row, text="🔍  Scan Files",
    fg_color="#065f46", hover_color="#047857", command=scan_files, **BTN)
btn_scan.pack(side="left", expand=True, fill="x", padx=6)

btn_update = ctk.CTkButton(btn_row, text="🔄  Update Hashes",
    fg_color="#5b21b6", hover_color="#4c1d95", command=update_hashes, **BTN)
btn_update.pack(side="left", expand=True, fill="x", padx=6)

btn_audit_log = ctk.CTkButton(btn_row, text="📋  Audit Log",
    fg_color="#374151", hover_color="#4B5563", command=open_audit_log, **BTN)
btn_audit_log.pack(side="left", expand=True, fill="x", padx=(6, 0))

# ── Automation card ──────────────────────────────────────────────────────
auto_card = ctk.CTkFrame(body, fg_color=CARD, corner_radius=10)
auto_card.pack(fill="x", pady=(0, 12))

ctk.CTkLabel(auto_card, text="  AUTOMATION",
             font=("Segoe UI", 10, "bold"), text_color=MUTED).pack(anchor="w", padx=16, pady=(10, 4))

auto_row = ctk.CTkFrame(auto_card, fg_color="transparent")
auto_row.pack(fill="x", padx=16, pady=(0, 12))

# Watcher button
btn_watcher = ctk.CTkButton(auto_row, text="👁  Start Watcher",
    fg_color="#065f46", hover_color="#047857",
    font=("Segoe UI", 13, "bold"), height=40, corner_radius=9,
    command=start_watcher)
btn_watcher.pack(side="left", expand=True, fill="x", padx=(0, 12))

# Divider
ctk.CTkFrame(auto_row, fg_color=BORDER, width=1).pack(side="left", fill="y", padx=(0, 12), pady=4)

# Scheduler with interval input
ctk.CTkLabel(auto_row, text="Every", font=("Segoe UI", 13), text_color=MUTED).pack(side="left", padx=(0, 6))
interval_entry = ctk.CTkEntry(auto_row, width=55, height=40, font=("Segoe UI", 13),
                               placeholder_text="60")
interval_entry.pack(side="left")
interval_entry.insert(0, "60")
ctk.CTkLabel(auto_row, text="min", font=("Segoe UI", 13), text_color=MUTED).pack(side="left", padx=(4, 10))

btn_scheduler = ctk.CTkButton(auto_row, text="⏰  Start Scheduler",
    fg_color="#1d4ed8", hover_color="#1e40af",
    font=("Segoe UI", 13, "bold"), height=40, corner_radius=9,
    command=start_scheduler)
btn_scheduler.pack(side="left", expand=True, fill="x")

# ── Activity log ─────────────────────────────────────────────────────────
log_card = ctk.CTkFrame(body, fg_color=CARD, corner_radius=10)
log_card.pack(fill="both", expand=True)

log_header = ctk.CTkFrame(log_card, fg_color=BORDER, height=38, corner_radius=0)
log_header.pack(fill="x")
log_header.pack_propagate(False)

dot_row = ctk.CTkFrame(log_header, fg_color="transparent")
dot_row.pack(side="left", padx=12, pady=12)
for col in ["#ff5f57", "#febc2e", "#28c840"]:
    ctk.CTkFrame(dot_row, fg_color=col, width=12, height=12, corner_radius=6).pack(side="left", padx=3)

ctk.CTkLabel(log_header, text="activity log", font=("Courier New", 11), text_color=MUTED).pack(side="left", padx=8)
ctk.CTkButton(log_header, text="Clear", width=60, height=26, font=("Segoe UI", 11),
              fg_color="#2a2d3e", hover_color="#3a3d4e", corner_radius=6,
              command=clear_log).pack(side="right", padx=12, pady=6)

log_frame = ctk.CTkFrame(log_card, fg_color="#0a0c17", corner_radius=0)
log_frame.pack(fill="both", expand=True, padx=2, pady=(0, 2))

status_box = tk.Text(log_frame, bg="#0a0c17", fg=TEXT, font=("Consolas", 13),
                     insertbackground=ACCENT, selectbackground=ACCENT2,
                     relief="flat", bd=0, padx=14, pady=10, wrap="word", state="disabled")
status_box.pack(side="left", fill="both", expand=True)

scrollbar = ctk.CTkScrollbar(log_frame, command=status_box.yview)
scrollbar.pack(side="right", fill="y")
status_box.configure(yscrollcommand=scrollbar.set)

status_box.tag_config("timestamp", foreground=MUTED,    font=("Consolas", 12))
status_box.tag_config("success",   foreground=GREEN)
status_box.tag_config("danger",    foreground=RED,      font=("Consolas", 13, "bold"))
status_box.tag_config("warn",      foreground=YELLOW)
status_box.tag_config("info",      foreground=TEXT)
status_box.tag_config("muted",     foreground=MUTED)
status_box.tag_config("divider",   foreground=ACCENT2,  font=("Consolas", 12, "bold"))
status_box.tag_config("summary",   foreground=ACCENT,   font=("Consolas", 13, "bold"))

# ── Boot message ─────────────────────────────────────────────────────────
log("System ready.  Select a folder and click Initialize to begin.", "info")
log("💡 Tip: Initialize first, then use Watcher or Scheduler for auto-monitoring.", "muted")

app.mainloop()