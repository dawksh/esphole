#!/usr/bin/env python3
"""Build a checked, sorted flash hash list from the same sources as esp32-c3-adblock."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
import sys
import urllib.request
import zlib

DEFAULT_SOURCES = [
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
]
AGGRESSIVE_SOURCES = [
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt",
]
MAGIC = b"ESPHBL1\0"
HEADER = struct.Struct("<8sIIIIII")
HASH_BYTES = 5
MAX_ENTRIES = 600_000
ADBLOCK = re.compile(r"^(@@)?\|\|([a-z0-9._-]+)\^?$", re.I)
DOMAIN = re.compile(r"^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$")


def normalize(domain):
    domain = domain.strip().lower().rstrip(".")
    if domain.startswith("www."):
        domain = domain[4:]  # Same canonicalization as the referenced project's builder.
    if not domain or len(domain) > 253 or not DOMAIN.fullmatch(domain):
        return None
    if any(len(label) > 63 for label in domain.split(".")):
        return None
    try:
        ipaddress.ip_address(domain)
        return None
    except ValueError:
        return domain


def parse_source(text):
    domains, allowed, skipped = set(), set(), 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!", "[")):
            continue
        if any(marker in line for marker in ("##", "#@#", "#?#", "#%#")):
            skipped += 1
            continue
        match = ADBLOCK.fullmatch(line)
        if match:
            domain = normalize(match.group(2))
            if domain:
                (allowed if match.group(1) else domains).add(domain)
            else:
                skipped += 1
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if parts[0] in ("0.0.0.0", "127.0.0.1", "::1", "::"):
            parts = parts[1:]
        elif len(parts) != 1:
            skipped += 1
            continue
        for item in parts:
            domain = normalize(item)
            if domain:
                domains.add(domain)
            else:
                skipped += 1
    return domains, allowed, skipped


def fnv40(domain):
    value = 0xCBF29CE484222325
    for byte in domain.encode("ascii"):
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value & 0xFFFFFFFFFF


def make_blob(domains):
    hashes = sorted({fnv40(domain) for domain in domains})
    if not hashes:
        raise ValueError("Refusing an empty blocklist")
    if len(hashes) > MAX_ENTRIES:
        raise ValueError(f"List has {len(hashes):,} entries; flash budget is {MAX_ENTRIES:,}")
    payload = b"".join(value.to_bytes(HASH_BYTES, "little") for value in hashes)
    crc = zlib.crc32(payload)
    header = HEADER.pack(MAGIC, 1, HASH_BYTES, len(hashes), crc, len(domains), 0)
    return header + payload, len(domains) - len(hashes)


def read_source(source):
    if source.startswith(("https://", "http://")):
        request = urllib.request.Request(source, headers={"User-Agent": "ESP-Hole-blocklist-builder/1"})
        with urllib.request.urlopen(request, timeout=90) as response:
            data = response.read(50_000_001)
        if len(data) > 50_000_000:
            raise ValueError(f"Source exceeds 50 MB: {source}")
    else:
        data = Path(source).read_bytes()
    text = data.decode("utf-8-sig")
    domains, allowed, skipped = parse_source(text)
    if not domains:
        raise ValueError(f"No valid domains in source: {source}")
    return domains, allowed, {
        "url": source, "sha256": hashlib.sha256(data).hexdigest(),
        "download_bytes": len(data), "domains": len(domains), "skipped": skipped,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path, default=Path("data/blocklist.bin"))
    parser.add_argument("sources", nargs="*")
    parser.add_argument("--aggressive", action="store_true", help="Use the project's larger set; also blocks social/messaging")
    parser.add_argument("--domains-output", type=Path, default=Path("build/blocklist-domains.txt"))
    args = parser.parse_args()
    if args.aggressive and args.sources:
        parser.error("Choose either --aggressive or explicit source paths/URLs")
    outputs = [args.output, args.domains_output, args.output.with_suffix(".json")]
    aliases = any(left.exists() and right.exists() and left.samefile(right)
                  for i, left in enumerate(outputs) for right in outputs[i + 1:])
    if len({path.resolve() for path in outputs}) != len(outputs) or aliases:
        parser.error("Blocklist, domain list and manifest must use different output paths")
    sources = args.sources or (AGGRESSIVE_SOURCES if args.aggressive else DEFAULT_SOURCES)
    domains, allowed, provenance = set(), set(), []
    # Any failed download aborts before the existing artifact is replaced.
    with ThreadPoolExecutor(max_workers=4) as pool:
        for entries, exceptions, metadata in pool.map(read_source, sources):
            domains.update(entries)
            allowed.update(exceptions)
            provenance.append(metadata)
            print(f"{metadata['domains']:,} domains: {metadata['url']}", flush=True)
    domains -= allowed
    blob, collisions = make_blob(domains)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_suffix(args.output.suffix + ".tmp")
    temporary.write_bytes(blob)
    temporary.replace(args.output)
    args.domains_output.parent.mkdir(parents=True, exist_ok=True)
    args.domains_output.write_text("\n".join(sorted(domains)) + "\n")
    manifest = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "reference_project": "https://github.com/M-Abozaid/esp32-c3-adblock",
        "profile": "custom" if args.sources else "aggressive" if args.aggressive else "default",
        "sources": provenance, "source_domains": len(domains), "hash_entries": (len(blob) - HEADER.size) // HASH_BYTES,
        "hash_bits": HASH_BYTES * 8, "hash_collisions": collisions, "file_bytes": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(), "payload_crc32": f"{zlib.crc32(blob[HEADER.size:]):08x}",
    }
    args.output.with_suffix(".json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Built {manifest['hash_entries']:,} hash entries in {len(blob):,} bytes; collisions={collisions}")
    print(f"Flash capacity: {MAX_ENTRIES:,} entries. Artifact: {args.output}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit(f"ERROR: {error}")
