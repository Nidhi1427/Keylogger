"""Read-only Windows process listing and executable byte-signature inspection."""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

SIGNATURES = (b"SetWindowsHookExA", b"SetWindowsHookExW", b"GetAsyncKeyState", b"RegisterRawInputDevices", b"GetRawInputData")
MAX_SIZE = 50 * 1024 * 1024
NOTICE = ("Executable byte matches are not verified imports or evidence of an active hook. "
          "Legitimate software may match; inaccessible, large, interpreted, or obfuscated code may be missed.")


def inspect_binary(path):
    path = Path(path)
    if path.stat().st_size > MAX_SIZE:
        raise OSError("Executable exceeds 50 MiB inspection limit")
    data = path.read_bytes()
    return [signature.decode("ascii") for signature in SIGNATURES if signature in data]


def inspect_processes():
    if sys.platform != "win32":
        raise OSError("Process inspection is available on Windows only")
    result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                             "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress"],
                            capture_output=True, text=True, timeout=30, check=True)
    processes = json.loads(result.stdout or "[]")
    if isinstance(processes, dict):
        processes = [processes]
    cache = {}
    output = []
    for process in processes:
        path = process.get("ExecutablePath")
        item = {"pid": process.get("ProcessId"), "name": process.get("Name"), "path": path}
        if not path:
            item["error"] = "Executable path unavailable (permissions or process exited)"
        else:
            key = os.path.normcase(path)
            if key not in cache:
                try:
                    cache[key] = {"signatures": inspect_binary(path)}
                except OSError as exc:
                    cache[key] = {"error": str(exc)}
            item.update(cache[key])
        output.append(item)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write JSON report to a local file")
    args = parser.parse_args()
    try:
        processes = inspect_processes()
        result = json.dumps({"notice": NOTICE, "processes": processes}, indent=2)
        if args.output:
            args.output.write_text(result + "\n", encoding="utf-8")
        else:
            print(result)
    except subprocess.CalledProcessError as exc:
        print(f"Process inspection failed: {exc.stderr.strip() or exc}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"Process inspection failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
