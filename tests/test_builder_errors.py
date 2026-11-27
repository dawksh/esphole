from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "build_blocklist.py"


class BuilderErrorTests(unittest.TestCase):
    def test_invalid_sources_report_an_error_without_replacing_outputs(self):
        for case, contents, expected in (
            ("missing", None, "No such file"),
            ("empty", b"# no domains\n", "No valid domains"),
            ("encoding", b"\xff", "decode"),
            ("exceptions", b"ads.example\n@@||ads.example^\n", "Refusing an empty blocklist"),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "source.txt"
                if contents is not None:
                    source.write_bytes(contents)
                output, manifest, names = root / "blocklist.bin", root / "blocklist.json", root / "domains.txt"
                for path in (output, manifest, names):
                    path.write_bytes(b"original " + path.name.encode())
                before = {path: path.read_bytes() for path in (output, manifest, names)}
                result = subprocess.run(
                    [sys.executable, str(TOOL), str(output), str(source), "--domains-output", str(names)],
                    text=True, capture_output=True, timeout=5,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(expected, result.stderr)
                self.assertTrue(result.stderr.startswith("ERROR: "), result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(before, {path: path.read_bytes() for path in before})
                self.assertFalse(output.with_suffix(".bin.tmp").exists())


if __name__ == "__main__":
    unittest.main()
