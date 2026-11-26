import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_blocklist as builder

TOOL = Path(__file__).resolve().parents[1] / "tools" / "inspect_blocklist.py"


class InspectTests(unittest.TestCase):
    def invoke(self, blob, *arguments):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "blocklist.bin"
            path.write_bytes(blob)
            result = subprocess.run([sys.executable, str(TOOL), str(path), *arguments],
                                    text=True, capture_output=True, timeout=5)
            self.assertEqual(path.read_bytes(), blob)
            return result

    def test_lookup_matches_firmware_suffix_scope_without_stripping_www(self):
        blob, _ = builder.make_blob({"ads.example", "www.only.example", "_metrics.example"})
        # make_blob hashes literal names, independently of source canonicalization.
        result = self.invoke(blob, "PIXEL.Ads.Example.", "badads.example", "only.example", "www.only.example", "local", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["hash_entries"], 3)
        self.assertEqual(report["file_bytes"], 47)
        self.assertEqual([item["blocked"] for item in report["checks"]], [True, False, False, True, False])
        self.assertEqual(report["checks"][0]["matched_suffix"], "ads.example")
        self.assertEqual(report["checks"][0]["hash"], f"{builder.fnv40('ads.example'):010x}")
        self.assertIn("RAM", report["scope"])
        self.assertIn("collision", report["scope"])

    def test_corrupt_headers_checksum_sort_and_length_fail_without_json(self):
        blob, _ = builder.make_blob({"a.example", "b.example"})
        invalid = [blob[:8], blob[:-1], blob + b"\0"]
        for offset in (0, 8, 12, 16, 20, 28, 32):
            changed = bytearray(blob)
            changed[offset] ^= 0xff
            invalid.append(changed)
        changed = bytearray(blob)
        changed[24:28] = (1).to_bytes(4, "little")
        invalid.append(changed)
        for payload in (blob[37:] + blob[32:37], blob[32:37] * 2):
            header = bytearray(blob[:32])
            header[20:24] = zlib.crc32(payload).to_bytes(4, "little")
            invalid.append(header + payload)
        for index, data in enumerate(invalid):
            with self.subTest(case=index):
                result = self.invoke(data, "--json")
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.startswith("ERROR: "), result.stderr)
                self.assertNotIn("Traceback", result.stderr)

        # Source count can exceed fingerprints when distinct names collide.
        changed = bytearray(blob)
        changed[24:28] = (3).to_bytes(4, "little")
        self.assertEqual(self.invoke(changed, "--json").returncode, 0)

    def test_human_output_and_invalid_domains(self):
        blob, _ = builder.make_blob({"ads.example"})
        result = self.invoke(blob, "ads.example", "allowed.example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 hash entries", result.stdout)
        self.assertIn("MATCH ads.example", result.stdout)
        self.assertIn("CLEAR allowed.example", result.stdout)
        for domain in ("bad..example", "café.example", "https://bad.example", "a" * 64 + ".example"):
            result = self.invoke(blob, domain)
            self.assertEqual(result.returncode, 2, result.stderr)


if __name__ == "__main__":
    unittest.main()
