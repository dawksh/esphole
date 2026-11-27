#!/usr/bin/env python3
"""Check ESP-Hole through its LAN DNS socket without USB or configuration changes."""
import argparse
import ipaddress
import json
import math
import secrets
import socket
import struct
import time

TYPES = {"A": 1, "AAAA": 28}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def ipv4_address(text):
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError as error:
        raise argparse.ArgumentTypeError("Use the DNS server's IPv4 address, not a hostname") from error


def domain_name(text):
    name = text.lower().removesuffix(".")
    labels = name.split(".")
    if not (0 < len(name) <= 253 and name.isascii() and
            all(0 < len(label) <= 63 and all(c.isalnum() or c in "-_" for c in label) for label in labels)):
        raise argparse.ArgumentTypeError("Use an ASCII/Punycode domain with nonempty labels of at most 63 bytes")
    return name


def positive_timeout(text):
    value = float(text)
    if not math.isfinite(value) or not 0 < value <= 30:
        raise argparse.ArgumentTypeError("Timeout must be finite and between 0 and 30 seconds")
    return value


def port_number(text):
    value = int(text)
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("Port must be between 1 and 65535")
    return value


def make_query(domain, qtype, transaction_id=None):
    name = domain_name(domain)
    wire_name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"
    identifier = secrets.randbits(16) if transaction_id is None else transaction_id
    return struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 0) + wire_name + struct.pack("!HH", TYPES[qtype], 1)


def check_dns(server, port, domain, qtype, expected_rcode, timeout):
    query = make_query(domain, qtype)
    result = {"domain": domain, "type": qtype, "expected_rcode": expected_rcode,
              "rcode": None, "answers": 0, "ignored_packets": 0, "ok": False, "error": None}
    started = time.monotonic()
    deadline = started + timeout
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as channel:
            channel.connect((server, port))
            channel.send(query)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                channel.settimeout(remaining)
                reply = channel.recv(65535)
                if len(reply) < len(query):
                    result["ignored_packets"] += 1
                    continue
                identifier, flags, questions, answers, _, _ = struct.unpack_from("!6H", reply)
                if (identifier != struct.unpack_from("!H", query)[0] or not flags & 0x8000 or
                        flags & 0x7800 or questions != 1 or reply[12:len(query) - 4].lower() != query[12:-4] or
                        reply[len(query) - 4:len(query)] != query[-4:]):
                    result["ignored_packets"] += 1
                    continue
                rcode = flags & 15
                result["rcode"] = RCODES.get(rcode, str(rcode))
                result["answers"] = answers
                if flags & 0x0200:
                    result["error"] = "truncated response; TCP fallback is required"
                elif rcode != expected_rcode:
                    result["error"] = f"expected {RCODES[expected_rcode]}, received {result['rcode']}"
                elif expected_rcode == 0 and not answers:
                    result["error"] = "NOERROR without answer records; choose a name that resolves for this type"
                else:
                    result["ok"] = True
                break
    except TimeoutError:
        result["error"] = "timed out waiting for a matching DNS response"
    except PermissionError as error:
        result["error"] = f"{error}; check local-network access for this terminal"
    except OSError as error:
        result["error"] = str(error)
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Exit 0: all checks pass; 1: a DNS check failed; 2: invalid arguments. This does not test browser DoH, VPN bypass or change system DNS.")
    parser.add_argument("--server", required=True, type=ipv4_address, help="ESP-Hole's LAN IPv4 address")
    parser.add_argument("--port", default=53, type=port_number)
    parser.add_argument("--timeout", default=2.0, type=positive_timeout, help="Seconds per query (default: 2)")
    parser.add_argument("--allowed", default="example.com", type=domain_name, help="Name expected to resolve with an answer")
    parser.add_argument("--blocked", default="ads.example.test", type=domain_name, help="Name expected to return NXDOMAIN (default: a starter rule)")
    parser.add_argument("--type", dest="types", action="append", choices=TYPES, help="Question type; repeat as needed (default: A and AAAA over IPv4 UDP)")
    parser.add_argument("--json", action="store_true", help="Emit one machine-readable JSON report")
    args = parser.parse_args()
    checks = [check_dns(args.server, args.port, name, qtype, expected, args.timeout)
              for name, expected in ((args.allowed, 0), (args.blocked, 3))
              for qtype in dict.fromkeys(args.types or TYPES)]
    report = {"server": args.server, "port": args.port, "ok": all(item["ok"] for item in checks), "checks": checks}
    if args.json:
        print(json.dumps(report, allow_nan=False))
    else:
        for item in checks:
            detail = item["error"] or f"{item['rcode']} answers={item['answers']}"
            print(f"{'PASS' if item['ok'] else 'FAIL'} {item['domain']} {item['type']}: {detail} ({item['elapsed_ms']:.1f} ms)")
        print(f"{sum(item['ok'] for item in checks)}/{len(checks)} DNS checks passed against {args.server}:{args.port}")
        if not report["ok"]:
            print("Verify the board IP/power/Wi-Fi; use USB status to inspect busy, timeouts and flash_status.")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
