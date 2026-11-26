import contextlib
import json
from pathlib import Path
import socketserver
import struct
import subprocess
import sys
import threading
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "diagnose_dns.py"


@contextlib.contextmanager
def dns_fixture(mode="normal"):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            query, channel = self.request
            self.server.queries.append(query)
            if mode == "timeout":
                return
            blocked = query[12:].startswith(b"\x03ads\x07example\x04test\0")
            rcode = 2 if mode == "servfail" else 3 if blocked and mode != "unblocked" else 0
            reply = bytearray(query)
            reply[2:4] = bytes([0x83 if mode == "truncated" else 0x81, 0x80 | rcode])
            if mode == "case-echo":
                reply[12:-4] = reply[12:-4].upper()
            if rcode == 0:
                qtype = struct.unpack("!H", query[-4:-2])[0]
                address = b"\x7f\0\0\x01" if qtype == 1 else b"\0" * 15 + b"\x01"
                reply[6:8] = b"\0\x01"
                reply.extend(struct.pack("!HHHIH", 0xc00c, qtype, 1, 60, len(address)) + address)
            if mode == "stale":
                wrong = bytearray(reply)
                wrong[0] ^= 0xff
                channel.sendto(wrong, self.client_address)
                wrong = bytearray(reply)
                wrong[len(query) - 3] ^= 1
                channel.sendto(wrong, self.client_address)
                channel.sendto(b"\0", self.client_address)
            channel.sendto(reply, self.client_address)

    with socketserver.UDPServer(("127.0.0.1", 0), Handler) as server:
        server.queries = []
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=2)
            assert not thread.is_alive()


class DnsDoctorTests(unittest.TestCase):
    def invoke(self, fixture, *arguments):
        return subprocess.run(
            [sys.executable, str(TOOL), "--server", "127.0.0.1", "--port", str(fixture.server_address[1]), "--timeout", "0.1", *arguments],
            text=True, capture_output=True, timeout=5,
        )

    def test_real_udp_checks_allowed_and_blocked_a_and_aaaa(self):
        with dns_fixture() as fixture:
            result = self.invoke(fixture, "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertTrue(report["ok"])
            self.assertEqual(len(report["checks"]), 4)
            self.assertEqual({item["type"] for item in report["checks"]}, {"A", "AAAA"})
            self.assertTrue(all(item["ok"] for item in report["checks"]))
            self.assertEqual(len(fixture.queries), 4)

    def test_stale_or_malformed_replies_are_ignored(self):
        with dns_fixture("stale") as fixture:
            result = self.invoke(fixture, "--json", "--type", "A")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(all(item["ignored_packets"] == 3 for item in json.loads(result.stdout)["checks"]))

    def test_question_name_echo_is_case_insensitive(self):
        with dns_fixture("case-echo") as fixture:
            result = self.invoke(fixture, "--json")
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertTrue(all(item["ok"] for item in json.loads(result.stdout)["checks"]))

    def test_unblocked_name_fails_the_blocking_check(self):
        with dns_fixture("unblocked") as fixture:
            result = self.invoke(fixture, "--json")
            self.assertEqual(result.returncode, 1, result.stderr)
            checks = json.loads(result.stdout)["checks"]
            self.assertEqual(sum(item["ok"] for item in checks), 2)
            self.assertTrue(all("expected NXDOMAIN" in item["error"] for item in checks if not item["ok"]))

    def test_timeout_servfail_and_truncation_are_distinct(self):
        for mode, expected in (("timeout", "timed out"), ("servfail", "SERVFAIL"), ("truncated", "truncated")):
            with self.subTest(mode=mode), dns_fixture(mode) as fixture:
                result = self.invoke(fixture, "--json", "--type", "A")
                self.assertEqual(result.returncode, 1, result.stderr)
                checks = json.loads(result.stdout)["checks"]
                self.assertTrue(all(not item["ok"] and expected in item["error"] for item in checks))

    def test_human_output_and_invalid_arguments(self):
        with dns_fixture() as fixture:
            result = self.invoke(fixture, "--type", "A")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("2/2 DNS checks passed", result.stdout)
            self.assertIn("NXDOMAIN", result.stdout)
            before = len(fixture.queries)
            for arguments in (("--timeout", "nan"), ("--timeout", "0"), ("--port", "0"), ("--allowed", "bad..example"), ("--server", "not-an-ip")):
                result = self.invoke(fixture, *arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(len(fixture.queries), before)


if __name__ == "__main__":
    unittest.main()
