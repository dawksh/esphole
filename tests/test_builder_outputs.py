from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

BUILDER = Path(__file__).resolve().parents[1] / "tools" / "build_blocklist.py"


class BuilderOutputTests(unittest.TestCase):
    def invoke(self, output, source, names):
        return subprocess.run(
            [sys.executable, str(BUILDER), str(output), str(source), "--domains-output", str(names)],
            capture_output=True, text=True,
        )

    def test_colliding_outputs_are_rejected_before_replacing_files(self):
        for collision in ("binary", "manifest", "json-extension", "relative", "symlink", "hardlink"):
            with self.subTest(collision=collision), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "source.txt"
                source.write_text("ads.example\ntracker.example\n")
                output = root / ("blocklist.json" if collision == "json-extension" else "blocklist.bin")
                manifest = output.with_suffix(".json")
                output.write_bytes(b"existing binary")
                if manifest != output:
                    manifest.write_text("existing manifest")
                names = root / "domains.txt"
                if collision == "binary":
                    names = output
                elif collision == "manifest":
                    names = manifest
                elif collision == "relative":
                    (root / "nested").mkdir()
                    names = root / "nested" / ".." / output.name
                elif collision == "symlink":
                    names.symlink_to(output)
                elif collision == "hardlink":
                    names.hardlink_to(output)
                else:
                    names.write_text("existing names")
                before = {path: path.read_bytes() for path in (source, output, manifest, names)}
                result = self.invoke(output, source, names)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("different output paths", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual({path: path.read_bytes() for path in before}, before)
                self.assertFalse(output.with_suffix(output.suffix + ".tmp").exists())

    def test_separate_outputs_produce_a_binary_and_matching_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, output, names = root / "source.txt", root / "out.bin", root / "names.txt"
            source.write_text("tracker.example\nads.example\n")
            result = self.invoke(output, source, names)
            self.assertEqual(result.returncode, 0, result.stderr)
            blob = output.read_bytes()
            self.assertTrue(blob.startswith(b"ESPHBL1\0"))
            self.assertEqual(len(blob), 42)
            manifest = json.loads(output.with_suffix(".json").read_text())
            self.assertEqual(manifest["file_bytes"], len(blob))
            self.assertEqual(manifest["hash_entries"], 2)
            self.assertEqual(names.read_text(), "ads.example\ntracker.example\n")


if __name__ == "__main__":
    unittest.main()
