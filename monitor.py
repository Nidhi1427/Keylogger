"""Visible, opt-in keyboard-event demonstration. No global keyboard hooks."""
import argparse
import datetime as dt
import json
import sys
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


def classify(event):
    if event.keysym in {"Shift_L", "Shift_R", "Control_L", "Control_R", "Alt_L", "Alt_R", "Meta_L", "Meta_R", "Super_L", "Super_R"}:
        return "modifier"
    if event.keysym in {"Return", "Tab", "Escape", "BackSpace", "Delete", "Left", "Right", "Up", "Down", "Home", "End", "Prior", "Next"}:
        return "control"
    if event.char and event.char.isprintable():
        return "printable"
    return "other"


class Session:
    def __init__(self, log_path=None, exclusive=False):
        self.exclusive = exclusive
        self.log_path = Path(log_path) if log_path else None
        self.file = None
        self.active = False
        self.count = 0
        self.started = None

    def start(self):
        if self.active:
            return
        self.file = self.log_path.open("x" if self.exclusive else "a", encoding="utf-8") if self.log_path else None
        self.active = True
        self.count = 0
        self.started = time.monotonic()
        try:
            self.emit("session_started")
        except (OSError, ValueError):
            self.abort()
            raise

    def emit(self, kind, category=None):
        if not self.active:
            return None
        record = {"time": dt.datetime.now(dt.timezone.utc).isoformat(), "event": kind}
        if category is not None:
            record["category"] = category
        line = json.dumps(record)
        if self.file is not None:
            self.file.write(line + "\n")
            self.file.flush()
        print(line, flush=True)
        if kind == "key_press":
            self.count += 1
        return record

    def abort(self):
        stream, self.file = self.file, None
        self.active = False
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass

    def stop(self):
        if not self.active:
            return
        try:
            self.emit("session_stopped")
        finally:
            self.abort()


class App:
    def __init__(self, root, log_path):
        self.root = root
        self.session = Session(log_path)
        self.path = tk.StringVar(value=str(log_path))
        self.memory_only = tk.BooleanVar(value=False)
        self.retention = tk.StringVar(value="Keep log")
        root.title("Keyboard event security lab")
        root.geometry("760x600")
        frame = ttk.Frame(root, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Keyboard event test", font=("TkDefaultFont", 15, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Only this test area receives events. Characters are never recorded.\nDo not enter passwords or sensitive information.").pack(anchor="w", pady=5)
        row = ttk.Frame(frame); row.pack(fill="x")
        ttk.Label(row, text="Log file:").pack(side="left")
        self.path_entry = ttk.Entry(row, textvariable=self.path)
        self.path_entry.pack(side="left", fill="x", expand=True, padx=5)
        self.choose_button = ttk.Button(row, text="Choose…", command=self.choose_path); self.choose_button.pack(side="left")
        options = ttk.Frame(frame); options.pack(fill="x", pady=5)
        self.memory_check = ttk.Checkbutton(options, text="Memory only (no log file)", variable=self.memory_only)
        self.memory_check.pack(side="left")
        ttk.Label(options, text="Retention:").pack(side="left", padx=(12, 4))
        self.retention_box = ttk.Combobox(options, textvariable=self.retention, state="readonly", values=("Keep log", "Delete log on stop"), width=19)
        self.retention_box.pack(side="left")
        self.status = ttk.Label(frame, text="STOPPED", foreground="black"); self.status.pack(anchor="w")
        self.stats = ttk.Label(frame, text="Events: 0 | Elapsed: 0s"); self.stats.pack(anchor="w")
        buttons = ttk.Frame(frame); buttons.pack(anchor="w", pady=5)
        self.start_button = ttk.Button(buttons, text="Start session", command=self.start); self.start_button.pack(side="left")
        self.stop_button = ttk.Button(buttons, text="Stop session", command=self.stop, state="disabled"); self.stop_button.pack(side="left", padx=5)
        ttk.Button(buttons, text="Clear display", command=lambda: self.events.delete(0, "end")).pack(side="left")
        self.delete_button = ttk.Button(buttons, text="Delete log…", command=self.delete_log); self.delete_button.pack(side="left", padx=5)
        ttk.Label(frame, text="Test area (click here and press keys):").pack(anchor="w")
        self.area = tk.Label(frame, text="Click here to test", relief="sunken", height=3, takefocus=True)
        self.area.pack(fill="x")
        self.area.bind("<Button-1>", lambda _event: self.area.focus_set())
        self.area.bind("<KeyPress>", self.on_key)
        ttk.Label(frame, text="Session events (latest 200):").pack(anchor="w", pady=(6, 0))
        self.events = tk.Listbox(frame, height=8); self.events.pack(fill="both", expand=True)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.update_clock()

    def choose_path(self):
        path = filedialog.asksaveasfilename(defaultextension=".jsonl", initialfile=Path(self.path.get()).name)
        if path:
            self.path.set(path)

    def set_controls(self, active):
        self.start_button.config(state="disabled" if active else "normal")
        self.stop_button.config(state="normal" if active else "disabled")
        for widget in (self.path_entry, self.choose_button, self.memory_check, self.delete_button):
            widget.config(state="disabled" if active else "normal")
        self.retention_box.config(state="disabled" if active else "readonly")

    def show_event(self, record):
        if record:
            self.events.insert("end", json.dumps(record))
            if self.events.size() > 200:
                self.events.delete(0)
            self.events.see("end")

    def update_clock(self):
        elapsed = int(time.monotonic() - self.session.started) if self.session.active else getattr(self, "elapsed", 0)
        self.stats.config(text=f"Events: {self.session.count} | Elapsed: {elapsed}s")
        self.root.after(250, self.update_clock)

    def start(self):
        if not self.memory_only.get() and not self.path.get().strip():
            messagebox.showerror("Unable to start", "Choose a log file or select memory-only mode.")
            return
        if not self.memory_only.get() and self.retention.get() == "Delete log on stop" and Path(self.path.get()).exists():
            messagebox.showerror("Choose a new log", "Delete-on-stop requires a new log file so existing data is not removed.")
            return
        self.session = Session(None if self.memory_only.get() else self.path.get(),
                               exclusive=self.retention.get() == "Delete log on stop")
        try:
            self.session.start()
        except (OSError, ValueError) as exc:
            messagebox.showerror("Unable to start", str(exc)); return
        self.elapsed = 0
        self.status.config(text="RECORDING — test area only", foreground="red")
        self.set_controls(True)
        self.area.focus_set()

    def on_key(self, event):
        if self.session.active:
            try:
                self.show_event(self.session.emit("key_press", classify(event)))
            except (OSError, ValueError) as exc:
                self.session.abort()
                self.status.config(text="STOPPED — output failed", foreground="black")
                self.set_controls(False)
                messagebox.showerror("Output failed", f"Recording stopped. {exc}")
        return "break"

    def stop(self):
        if not self.session.active:
            return
        self.elapsed = int(time.monotonic() - self.session.started)
        try:
            self.session.stop()
        except (OSError, ValueError) as exc:
            messagebox.showerror("Output failed", f"Recording stopped. {exc}")
        finally:
            self.status.config(text="STOPPED", foreground="black")
            self.set_controls(False)
        if self.session.log_path and self.retention.get() == "Delete log on stop":
            try:
                self.session.log_path.unlink(missing_ok=True)
            except OSError as exc:
                messagebox.showerror("Log not deleted", str(exc))

    def delete_log(self):
        if not self.path.get().strip():
            return
        path = Path(self.path.get())
        if messagebox.askyesno("Delete log", f"Permanently delete the entire file?\n{path}"):
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                messagebox.showerror("Log not deleted", str(exc))

    def close(self):
        self.stop()
        self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", default="keyboard_events.jsonl", help="local JSON Lines log path")
    args = parser.parse_args()
    try:
        root = tk.Tk()
        App(root, args.log)
        root.mainloop()
    except tk.TclError as exc:
        print(f"A graphical desktop with tkinter is required: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
