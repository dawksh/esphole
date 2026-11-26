#!/usr/bin/env python3
"""Validate a host blocklist artifact and check its suffix fingerprints without USB."""
import argparse
import json
from pathlib import Path
import sys
import zlib

from build_blocklist import HEADER, HASH_BYTES, MAGIC, MAX_ENTRIES, fnv40
from diagnose_dns import domain_name

SCOPE = "Bulk artifact only; live RAM blocks/allow exceptions are not included. A hash match can be a collision."


def read_artifact(path):
    with path.open("rb") as source:
        blob = source.read(HEADER.size + MAX_ENTRIES * HASH_BYTES + 1)
    if len(blob) < HEADER.size:
        raise ValueError("Incomplete blocklist header")
    magic, version, width, count, crc, source_count, reserved = HEADER.unpack_from(blob)
    if magic != MAGIC or version != 1 or width != HASH_BYTES or reserved:
        raise ValueError("Unsupported blocklist header")
    if not 0 < count <= MAX_ENTRIES or source_count < count or len(blob) != HEADER.size + count * HASH_BYTES:
        raise ValueError("Invalid entry count or file length")
    payload = blob[HEADER.size:]
    if zlib.crc32(payload) != crc:
        raise ValueError("Blocklist checksum mismatch")
    previous = -1
    for offset in range(0, len(payload), HASH_BYTES):
        value = int.from_bytes(payload[offset:offset + HASH_BYTES], "little")
        if value <= previous:
            raise ValueError("Blocklist hashes must be strictly increasing")
        previous = value
    return payload, {"hash_entries": count, "source_domains": source_count, "file_bytes": len(blob),
                     "payload_crc32": f"{crc:08x}", "scope": SCOPE}


def contains(payload, value):
    lo, hi = 0, len(payload) // HASH_BYTES
    while lo < hi:
        mid = (lo + hi) // 2
        candidate = int.from_bytes(payload[mid * HASH_BYTES:(mid + 1) * HASH_BYTES], "little")
        if candidate == value:
            return True
        if candidate < value:
            lo = mid + 1
        else:
            hi = mid
    return False


def check_domain(payload, domain):
    suffix = domain
    while suffix:
        value = fnv40(suffix)
        if contains(payload, value):
            return {"domain": domain, "blocked": True, "matched_suffix": suffix, "hash": f"{value:010x}"}
        suffix = suffix.partition(".")[2]
    return {"domain": domain, "blocked": False, "matched_suffix": None, "hash": None}


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=SCOPE + " Exit 0: valid artifact; 1: invalid/unreadable artifact; 2: invalid arguments.")
    parser.add_argument("artifact", type=Path, help="Generated blocklist.bin on this computer")
    parser.add_argument("domains", nargs="*", type=domain_name, help="Optional ASCII/Punycode hostnames to check")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report")
    args = parser.parse_args()
    payload, report = read_artifact(args.artifact)
    report["checks"] = [check_domain(payload, domain) for domain in args.domains]
    if args.json:
        print(json.dumps(report))
    else:
        print(f"VALID {report['hash_entries']:,} hash entries, {report['file_bytes']:,} bytes")
        for item in report["checks"]:
            detail = f"suffix={item['matched_suffix']} hash={item['hash']}" if item["blocked"] else "no suffix hash in artifact"
            print(f"{'MATCH' if item['blocked'] else 'CLEAR'} {item['domain']}: {detail}")
        print(SCOPE)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit(f"ERROR: {error}")
