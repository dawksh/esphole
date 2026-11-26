#!/usr/bin/env python3
"""Back up flash in verified chunks, retrying unreliable USB transfers."""
import argparse
import hashlib
import os
from pathlib import Path

import esptool


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True)
    parser.add_argument("--size", type=lambda s: int(s, 0), default=0x400000)
    parser.add_argument("--resume", action="store_true", help="Verify and continue an existing partial backup")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.size <= 0 or args.size % 4096:
        parser.error("Size must be a positive multiple of 4096")
    partial = args.output.with_suffix(args.output.suffix + ".partial")
    if args.output.exists() or (partial.exists() and not args.resume):
        parser.error("Output already exists; choose a new path or use --resume for a partial backup")
    existing = partial.stat().st_size if partial.exists() else 0
    if existing > args.size or (existing % 65536 and existing != args.size):
        parser.error("Partial backup is not aligned to a complete chunk")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    device = None
    try:
        with open(partial, "r+b" if partial.exists() else "x+b") as target:
            os.chmod(partial, 0o600)
            for offset in range(0, args.size, 65536):
                for attempt in range(4):
                    try:
                        if device is None:
                            device = esptool.detect_chip(args.port)
                            device = device.run_stub()
                            # Prefer reliability after a failed fast transfer.
                            if attempt == 0:
                                device.change_baud(230400)
                        length = min(65536, args.size - offset)
                        digest = device.flash_md5sum(offset, length).lower()
                        if offset < existing:
                            target.seek(offset)
                            data = target.read(length)
                            if hashlib.md5(data).hexdigest() != digest:
                                raise RuntimeError("Partial backup does not match connected flash")
                        else:
                            # Erased regions can be reconstructed only after a device-side hash check.
                            erased = b"\xff" * length
                            data = erased if hashlib.md5(erased).hexdigest() == digest else device.read_flash(offset, length)
                            if len(data) != length or hashlib.md5(data).hexdigest() != digest:
                                raise RuntimeError("Chunk checksum mismatch")
                            target.seek(offset)
                            target.write(data)
                        target.flush()
                        print(f"Verified {offset + length}/{args.size} bytes", flush=True)
                        break
                    except Exception as exc:
                        print(f"Retrying chunk at {offset:#x}: {type(exc).__name__}: {exc}", flush=True)
                        if device is not None:
                            device._port.close()
                        device = None
                        if attempt == 3:
                            raise
            os.fsync(target.fileno())
        partial.replace(args.output)
        digest = hashlib.sha256(args.output.read_bytes()).hexdigest()
        args.output.with_suffix(args.output.suffix + ".sha256").write_text(digest + "\n")
        print(f"Backup complete: {args.output}; SHA256 {digest}")
    finally:
        if device is not None:
            try:
                device.hard_reset()
            finally:
                device._port.close()


if __name__ == "__main__":
    main()
