from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_blocklist as builder


class BuilderTests(unittest.TestCase):
    def test_hosts_formats_and_normalization(self):
        domains, allowed, skipped = builder.parse_source("""
            # comment
            0.0.0.0 Ads.Example.com tracker.example.com # comment
            127.0.0.1 localhost
            ::1 pixel.example.com
            WWW.Ads.Example.com.
            0.0.0.0 0.0.0.0
            https://not-a-domain.test/path
        """)
        self.assertEqual(domains, {"ads.example.com", "tracker.example.com", "pixel.example.com"})
        self.assertFalse(allowed)
        self.assertGreater(skipped, 0)

    def test_adblock_does_not_turn_cosmetic_rules_into_blocks(self):
        domains, allowed, skipped = builder.parse_source("""
            ||ads.example.com^
            @@||allowed.example.com^
            legitimate.example##.ad-banner
            legitimate.example#@#.ad-banner
            ||modified.example^$third-party
            /regex.example/
            *.wild.example
        """)
        self.assertEqual(domains, {"ads.example.com"})
        self.assertEqual(allowed, {"allowed.example.com"})
        self.assertGreaterEqual(skipped, 5)

    def test_binary_format_and_checksum(self):
        domains = {"ads.example.com", "tracker.example.com"}
        blob, collisions = builder.make_blob(domains)
        magic, version, width, count, crc, sources, reserved = builder.HEADER.unpack_from(blob)
        self.assertEqual((magic, version, width, count, sources, reserved), (builder.MAGIC, 1, 5, 2, 2, 0))
        self.assertEqual(crc, zlib.crc32(blob[32:]))
        values = [int.from_bytes(blob[i:i + 5], "little") for i in range(32, len(blob), 5)]
        self.assertEqual(values, sorted(builder.fnv40(d) for d in domains))
        self.assertEqual(collisions, 0)
        self.assertEqual(blob, builder.make_blob(set(reversed(sorted(domains))))[0])

    def test_empty_and_capacity_are_rejected(self):
        with self.assertRaises(ValueError):
            builder.make_blob(set())
        with patch.object(builder, "MAX_ENTRIES", 1):
            with self.assertRaises(ValueError):
                builder.make_blob({"a.example", "b.example"})

    def test_missing_or_empty_source_is_not_silently_accepted(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.txt"
            path.write_text("# nothing\n")
            with self.assertRaises(ValueError):
                builder.read_source(str(path))
            with self.assertRaises(FileNotFoundError):
                builder.read_source(str(path) + ".missing")


if __name__ == "__main__":
    unittest.main()
