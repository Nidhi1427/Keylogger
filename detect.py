"""Inspect source for keyboard-monitoring indicators; findings are not verdicts."""
import argparse
import html
import json
import os
import re
from collections import defaultdict
from pathlib import Path

RULES = {
    "Windows low-level keyboard hook": re.compile(r"\b(?:SetWindowsHookEx[AW]?|WH_KEYBOARD_LL)\b"),
    "Windows asynchronous key state": re.compile(r"\bGetAsyncKeyState\b"),
    "Windows raw input": re.compile(r"\b(?:RegisterRawInputDevices|GetRawInputData)\b"),
    "Python pynput keyboard listener": re.compile(r"\b(?:from\s+pynput(?:\.keyboard)?\s+import\s+keyboard|from\s+pynput\.keyboard\s+import\s+Listener|pynput\.keyboard\.Listener|keyboard\.Listener\s*\()"),
    "Python keyboard library hook": re.compile(r"\bkeyboard\.(?:hook|on_press|read_event|record)\s*\("),
    "Linux input device access": re.compile(r"/dev/input/(?:event\d*|by-id/)"),
    "macOS event tap": re.compile(r"\bCGEventTapCreate\b"),
}
EXTENSIONS = {".py", ".c", ".h", ".cpp", ".cs", ".js", ".ts", ".ps1", ".java", ".go", ".rs"}
EXCLUDED = {".git", ".venv", "venv", "node_modules", "__pycache__"}
NOTICE = "Text matches can be benign or misleading; inspect context and authorization. This is not a malware verdict."
ADVICE = "Review surrounding code, purpose, consent, and data handling; verify runtime behavior separately."


def scan(path):
    path = Path(path)
    findings, errors = [], []
    if path.is_file():
        files = [path]
    else:
        files = []
        def onerror(exc):
            errors.append({"path": str(exc.filename), "error": str(exc)})
        for root, dirs, names in os.walk(path, followlinks=False, onerror=onerror):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not (Path(root) / d).is_symlink())
            files.extend(Path(root) / name for name in sorted(names) if Path(name).suffix.lower() in EXTENSIONS and not (Path(root) / name).is_symlink())
    for file in files:
        try:
            with file.open(encoding="utf-8", errors="replace") as stream:
                for number, line in enumerate(stream, 1):
                    for label, pattern in RULES.items():
                        if pattern.search(line):
                            findings.append({"path": str(file), "line": number, "indicator": label})
        except OSError as exc:
            errors.append({"path": str(file), "error": str(exc)})
    return findings, errors


def report(findings, errors):
    grouped = defaultdict(lambda: defaultdict(list))
    for item in findings:
        grouped[item["path"]][item["indicator"]].append(item["line"])
    return {"notice": NOTICE, "review_steps": ADVICE, "groups": {path: dict(indicators) for path, indicators in grouped.items()}, "findings": findings, "errors": errors}


def render_html(data):
    escape = html.escape
    sections = []
    for path, indicators in data["groups"].items():
        items = "".join(f"<li>{escape(label)}: lines {escape(', '.join(map(str, lines)))}</li>" for label, lines in indicators.items())
        sections.append(f"<h2>{escape(path)}</h2><ul>{items}</ul>")
    errors = "".join(f"<li>{escape(e['path'])}: {escape(e['error'])}</li>" for e in data["errors"])
    return f"<!doctype html><html lang='en'><meta charset='utf-8'><title>Keyboard monitoring indicator report</title><h1>Source indicator report</h1><p>{escape(NOTICE)}</p><p>{escape(ADVICE)}</p>{''.join(sections) or '<p>No indicators found.</p>'}<h2>Scan errors</h2><ul>{errors or '<li>None</li>'}</ul></html>"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="source file or directory to inspect")
    parser.add_argument("--format", choices=("text", "json", "html"), default="text")
    parser.add_argument("--output", type=Path, help="write report to this file instead of stdout")
    args = parser.parse_args()
    if not args.path.exists():
        parser.error("path does not exist")
    findings, errors = scan(args.path)
    data = report(findings, errors)
    if args.format == "json":
        output = json.dumps(data, indent=2)
    elif args.format == "html":
        output = render_html(data)
    else:
        lines = [NOTICE, ADVICE]
        for path, indicators in data["groups"].items():
            lines.append(f"\n{path}")
            for indicator, numbers in indicators.items():
                lines.append(f"  {indicator}: lines {', '.join(map(str, numbers))}")
        if not findings:
            lines.append("\nNo indicators found.")
        lines.extend(f"ERROR {e['path']}: {e['error']}" for e in errors)
        output = "\n".join(lines)
    if args.output:
        try:
            args.output.write_text(output + "\n", encoding="utf-8")
        except OSError as exc:
            parser.exit(2, f"Could not write report: {exc}\n")
    else:
        print(output)
    return 2 if errors else (1 if findings else 0)


if __name__ == "__main__":
    raise SystemExit(main())
