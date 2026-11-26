from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import manage


class RamImportTests(unittest.TestCase):
    def load(self, text, fields="max_domains=512 max_domain_bytes=16384"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "domains.txt"
            path.write_text(text)
            with patch.object(manage, "exchange", return_value=[fields]) as exchange:
                self.exchange = exchange
                manage.load_domains(object(), path)

    def test_invalid_later_domain_is_rejected_before_contacting_board(self):
        for invalid in ("https://invalid.example/path", "a..example", "café.example", "a" * 64 + ".example", ".", "bad\0.example"):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "Line 2: invalid domain"):
                    self.load("valid.example\n" + invalid + "\n")
                self.exchange.assert_not_called()

    def test_file_exceeding_text_budget_is_rejected_before_any_blocks(self):
        names = [f"{i:04d}." + ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 55]) for i in range(100)]
        with self.assertRaisesRegex(ValueError, "25300 bytes.*16384-byte"):
            self.load("\n".join(names))
        self.assertEqual([call.args[1] for call in self.exchange.call_args_list], ["status"])

    def test_valid_names_keep_www_and_deduplicate(self):
        self.load("0.0.0.0 WWW.Ads.Example. tracker.example # comment\n127.0.0.1 localhost\nwww.ADS.example\n")
        self.assertEqual([call.args[1] for call in self.exchange.call_args_list],
                         ["status", "block tracker.example", "block www.ads.example", "status"])

    def test_exact_budget_and_old_status_remain_supported(self):
        self.load("a.test\n", "max_domains=1 max_domain_bytes=7")
        self.assertEqual([call.args[1] for call in self.exchange.call_args_list], ["status", "block a.test", "status"])
        self.load("a.test\n", "max_domains=1")
        self.assertEqual([call.args[1] for call in self.exchange.call_args_list], ["status", "block a.test", "status"])


if __name__ == "__main__":
    unittest.main()
