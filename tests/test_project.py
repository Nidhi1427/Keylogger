import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from monitor import Session, classify
from detect import scan, report, render_html
from process_detect import inspect_binary


class MonitorTests(unittest.TestCase):
    def test_categories_and_sessions(self):
        self.assertEqual(classify(SimpleNamespace(keysym="p", char="p")), "printable")
        self.assertEqual(classify(SimpleNamespace(keysym="Return", char="\r")), "control")
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as terminal:
            path = Path(directory) / "events.jsonl"
            session = Session(path)
            for _ in range(2):
                session.start()
                session.start()
                session.emit("key_press", classify(SimpleNamespace(keysym="p", char="p")))
                session.stop()
                session.stop()
            records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(records), 6)
            self.assertEqual(set(records[1]), {"time", "event", "category"})
            self.assertEqual(records[1]["category"], "printable")
            self.assertEqual(len(terminal.getvalue().splitlines()), 6)
            self.assertFalse(session.active)

    def test_memory_mode_and_inactive(self):
        with contextlib.redirect_stdout(io.StringIO()):
            session = Session()
            self.assertIsNone(session.emit("key_press", "printable"))
            session.start()
            session.emit("key_press", "printable")
            self.assertEqual(session.count, 1)
            session.stop()
            self.assertFalse(session.active)

    def test_open_and_write_failure_stop_session(self):
        with tempfile.TemporaryDirectory() as directory:
            session = Session(Path(directory) / "missing" / "log")
            with self.assertRaises(OSError):
                session.start()
            self.assertFalse(session.active)
        session = Session()
        with mock.patch("builtins.print", side_effect=OSError("output failed")):
            with self.assertRaises(OSError):
                session.start()
        self.assertFalse(session.active)

    def test_exclusive_log_wont_overwrite_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing"
            path.write_text("keep", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                Session(path, exclusive=True).start()
            self.assertEqual(path.read_text(encoding="utf-8"), "keep")


class DetectionTests(unittest.TestCase):
    def test_fixtures_and_false_positive(self):
        root = Path(__file__).parent / "fixtures"
        findings, errors = scan(root)
        self.assertFalse(errors)
        self.assertEqual(len(findings), 2)  # Accessibility code can trigger an indicator.
        self.assertTrue(any("accessibility.py" in f["path"] for f in findings))
        self.assertFalse(any("focused.py" in f["path"] for f in findings))
        self.assertEqual(len(report(findings, errors)["groups"]), 2)

    def test_excluded_directory_and_html_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "skip.py").write_text("keyboard.on_press(x)", encoding="utf-8")
            (root / "review&sample.py").write_text("keyboard.on_press(x)", encoding="utf-8")
            findings, errors = scan(root)
            self.assertEqual(len(findings), 1)
            self.assertIn("review&amp;sample", render_html(report(findings, errors)))

    def test_binary_signatures(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(b"header GetAsyncKeyState footer")
            self.assertEqual(inspect_binary(path), ["GetAsyncKeyState"])


if __name__ == "__main__":
    unittest.main()
