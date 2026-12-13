# Keyboard event security lab

A visible, opt-in keyboard-event demo with separate source and Windows process inspection tools. Python 3 with tkinter and a graphical desktop are required; no third-party packages are needed.

## Demonstration

```powershell
python monitor.py
python monitor.py --log keyboard_events.jsonl
```

1. Choose a log file, or select **Memory only**. Choose **Keep log** or **Delete log on stop**. The latter requires a new file and deletes it when a normal stop or window close completes. If the application crashes or output fails, delete the file manually.
2. Click **Start session** and click the test area. Press keys to see metadata in the display and terminal. The recording indicator, count, and timer show session status.
3. Click **Stop session**. **Clear display** clears the on-screen list only; **Delete log** deletes the entire selected file after confirmation, including any older sessions. Kept logs are appended, so select a fresh filename to separate sessions.

Memory-only mode does not create a log, but events are still printed to the terminal and may be retained by terminal software. The screen displays the latest 200 key events until cleared or the window closes. No characters, individual key names, or clipboard contents are recorded. Event timing and categories can still reveal typing patterns. Avoid entering passwords or sensitive information even in the test area. Stored logs are unencrypted; control access and delete them when no longer needed.

## Source indicator detection

```powershell
python detect.py path\to\source
python detect.py path\to\source --format json --output report.json
python detect.py path\to\source --format html --output report.html
```

Example output:

```text
Text matches can be benign or misleading; inspect context and authorization. This is not a malware verdict.
Review surrounding code, purpose, consent, and data handling; verify runtime behavior separately.

example.py
  Python keyboard library hook: lines 12
```

The scanner groups indicators by file and type and provides line numbers and review guidance. It scans common source extensions, skips dependency/version-control directories and symlinks during directory traversal, and reports read errors. Exit codes: 0 for no findings, 1 for findings, 2 for errors. Text matching also finds comments and strings; aliases, binaries, obfuscation, and other APIs can be missed. Accessibility tools can legitimately match. Review the code and its context rather than treating a match as a verdict.

## Windows process inspection

```powershell
python process_detect.py --output processes.json
```

This optional, read-only Windows module uses PowerShell and CIM to list processes and available executable paths, then searches accessible executables up to 50 MiB for selected Windows API name byte strings. The JSON includes each process, matches, and per-process access errors. It does not install hooks or read process memory. **A byte match is not a verified import, proof the API is used, or proof a hook is active.** A clean report does not rule out monitoring: permissions, process exits, large binaries, dynamically resolved APIs, interpreters, and obfuscation limit coverage. Running it may reveal sensitive process paths in the report; protect the report accordingly. Exit code 2 means the inspection or report write failed.

## Architecture and threat model

```mermaid
flowchart LR
    User -->|explicit start / stop| UI[Visible test window]
    UI -->|focused test widget only| Categories[Event categories and timestamps]
    Categories --> Terminal
    Categories -->|optional| Log[Local JSONL log]
    Source[Source files] --> Scanner[Static indicator scanner]
    Processes[Windows process list and executable files] --> Inspector[Read-only signature inspector]
    Scanner --> Report[Review report]
    Inspector --> Report
```

The demonstration protects against accidental capture from other windows and fields by binding only to its dedicated, non-text widget. It does not install a global hook. It does not protect against a malicious user, another process, terminal recording, or sensitive metadata disclosure. The detection tools are educational heuristics, not continuous endpoint protection. Use them only on systems and files you are authorized to test.

## Validation

Run `python -m unittest discover -s tests`. Fixtures include a focused widget, a review sample, and legitimate accessibility code that intentionally produces a false positive.

Manual GUI checks:

- Start a session, click the test area and verify the count changes; focus another window and verify it does not.
- Stop, press keys in the test area, and verify the count does not change. Start and stop again.
- Check memory-only mode creates no log, the display clears, and delete-on-stop removes a newly created log.
- Try an invalid log location and verify recording does not start; check that closing the window stops a running session.
