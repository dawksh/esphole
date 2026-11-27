from collections import deque
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import manage


STATUS = [
    b"wifi=connected ip=192.168.1.37 dns=ready heap=17664 queries=42 answered=9 servfail=1\n",
    b"flash_status=ready flash_enabled=1 flash_domains=137062 cache_hits=3\n",
    b"mac=ec:fa:bc:df:93:09 ip_mode=dhcp wifi_saved=yes ip_settings=saved uptime_s=37\n",
]


class StatusTests(unittest.TestCase):
    def invoke(self, lines, *arguments):
        clock = 0
        queued = deque(lines)
        device = Mock()
        device.__enter__ = Mock(return_value=device)
        device.__exit__ = Mock(return_value=False)

        def read():
            nonlocal clock
            clock += 0.1
            return queued.popleft() if queued else b""

        device.readline.side_effect = read
        self.output = io.StringIO()
        with patch.object(sys, "argv", ["manage.py", "--port", "fake-board", "status", *arguments]), \
                patch.object(manage, "open_port", return_value=device), \
                patch.object(manage.time, "monotonic", side_effect=lambda: clock), \
                contextlib.redirect_stdout(self.output):
            manage.main()
        device.__exit__.assert_called_once()
        return device

    def test_json_snapshot_is_one_object_with_typed_counters(self):
        device = self.invoke([b"unrelated boot log password=must-not-appear\n", *STATUS], "--json")
        report = json.loads(self.output.getvalue())
        self.assertEqual(report["queries"], 42)
        self.assertEqual(report["servfail"], 1)
        self.assertIs(type(report["flash_enabled"]), int)
        self.assertEqual(report["wifi"], "connected")
        self.assertEqual(report["ip"], "192.168.1.37")
        self.assertEqual(report["mac"], "ec:fa:bc:df:93:09")
        self.assertNotIn("password", report)
        self.assertEqual(len(self.output.getvalue().splitlines()), 1)
        device.write.assert_called_once_with(b"status\n")

    def test_human_status_preserves_firmware_lines(self):
        self.invoke(STATUS)
        self.assertEqual(self.output.getvalue(), b"".join(STATUS).decode())

    def test_incomplete_status_and_board_error_never_emit_json(self):
        for lines in ([b"wifi=connected ip=192.168.1.37\n"], [b"ERROR test failure\n"], []):
            with self.subTest(lines=lines), self.assertRaises(RuntimeError):
                self.invoke(lines, "--json")
            self.assertEqual(self.output.getvalue(), "")

    def test_older_status_without_network_row_is_supported(self):
        self.invoke(STATUS[:2], "--json")
        report = json.loads(self.output.getvalue())
        self.assertEqual(report["queries"], 42)
        self.assertNotIn("mac", report)


if __name__ == "__main__":
    unittest.main()
