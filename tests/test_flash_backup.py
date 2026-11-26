import contextlib
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import backup_flash


class FlashBackupTests(unittest.TestCase):
    def invoke(self, output, size, data, resume=True):
        device = Mock()
        device.run_stub.return_value = device
        device.flash_md5sum.side_effect = lambda offset, n: hashlib.md5(data[offset:offset + n]).hexdigest()
        device.read_flash.side_effect = lambda offset, n: data[offset:offset + n]
        arguments = ["backup_flash.py", "--port", "fake-board", "--size", str(size), str(output)]
        if resume:
            arguments.append("--resume")
        with patch.object(sys, "argv", arguments), patch.object(backup_flash.esptool, "detect_chip", return_value=device) as detect, contextlib.redirect_stdout(io.StringIO()):
            self.detect = detect
            backup_flash.main()
        return device

    def test_resume_accepts_a_fully_written_final_short_chunk(self):
        for size in (4096, 65536 + 4096):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "snapshot.bin"
                partial = output.with_suffix(".bin.partial")
                data = b"\x5a" * size
                partial.write_bytes(data)
                device = self.invoke(output, size, data)
                self.assertEqual(output.read_bytes(), data)
                self.assertFalse(partial.exists())
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
                self.assertEqual(output.with_suffix(".bin.sha256").read_text(), hashlib.sha256(data).hexdigest() + "\n")
                device.read_flash.assert_not_called()
                device.hard_reset.assert_called_once()

    def test_resume_reads_only_the_missing_final_chunk(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "snapshot.bin"
            data = b"\x5a" * (65536 + 4096)
            output.with_suffix(".bin.partial").write_bytes(data[:65536])
            device = self.invoke(output, len(data), data)
            self.assertEqual(output.read_bytes(), data)
            device.read_flash.assert_called_once_with(65536, 4096)

    def test_resume_still_rejects_an_incomplete_middle_chunk(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "snapshot.bin"
            partial = output.with_suffix(".bin.partial")
            partial.write_bytes(b"\x5a" * 4096)
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    self.invoke(output, 65536 + 4096, b"\x5a" * (65536 + 4096))
                self.assertEqual(error.exception.code, 2)
                self.detect.assert_not_called()
            self.assertEqual(partial.read_bytes(), b"\x5a" * 4096)
            self.assertFalse(output.exists())

    def test_resume_verifies_existing_bytes_before_publishing(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "snapshot.bin"
            partial = output.with_suffix(".bin.partial")
            partial.write_bytes(b"\x33" * 65536)
            with self.assertRaisesRegex(RuntimeError, "does not match connected flash"):
                self.invoke(output, 65536, b"\x5a" * 65536)
            self.assertFalse(output.exists())
            self.assertEqual(partial.read_bytes(), b"\x33" * 65536)


if __name__ == "__main__":
    unittest.main()
