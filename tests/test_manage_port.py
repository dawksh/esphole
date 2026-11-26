from collections import deque
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

import serial

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import manage


class PortTests(unittest.TestCase):
    def connect(self, read, device=None):
        self.clock = 0
        self.device = device or Mock()
        self.device.readline.side_effect = read
        with patch.object(manage.serial, "Serial", return_value=self.device), patch.object(manage.time, "monotonic", side_effect=lambda: self.clock):
            return manage.open_port("fake-board")

    def test_ready_board_drains_status_then_returns_open_port(self):
        lines = deque([b"boot\n", b"wifi=connected dns=ready\n", b"flash_status=ready\n", b"mac=example\n", b""])

        def read():
            self.clock += 0.1
            return lines.popleft()

        device = self.connect(read)
        self.assertIs(device, self.device)
        self.assertFalse(device.dtr)
        self.assertFalse(device.rts)
        device.close.assert_not_called()
        device.write.assert_called_with(b"status\n")

    def test_continuous_logs_cannot_trap_startup_drain(self):
        reads = 0

        def read():
            nonlocal reads
            self.clock += 0.1
            reads += 1
            if reads > 30:
                raise AssertionError("unbounded startup drain")
            return b"wifi=connected dns=ready\n" if reads == 1 else b"background log\n"

        device = self.connect(read)
        self.assertIs(device, self.device)
        self.assertLess(self.clock, 1)
        device.close.assert_not_called()

    def test_read_exception_closes_port_and_preserves_error(self):
        def read():
            raise serial.SerialException("unplugged")

        with self.assertRaisesRegex(serial.SerialException, "unplugged"):
            self.connect(read)
        self.device.close.assert_called_once()

    def test_timeout_closes_port_once(self):
        def read():
            self.clock += 1
            return b""

        with self.assertRaisesRegex(RuntimeError, "within 12 seconds"):
            self.connect(read)
        self.device.close.assert_called_once()
        self.assertGreaterEqual(self.clock, 12)

    def test_open_failure_closes_partial_handle(self):
        device = Mock()
        device.open.side_effect = serial.SerialException("open failed")
        with self.assertRaisesRegex(serial.SerialException, "open failed"):
            self.connect(lambda: b"", device)
        device.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
