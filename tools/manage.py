#!/usr/bin/env python3
"""USB provisioning and RAM blocklist management; credentials never go into argv/files."""
import argparse
import getpass
import json
import sys
import time

import serial
from serial.tools import list_ports


def find_port(explicit):
    if explicit:
        return explicit
    ports = [p.device for p in list_ports.comports() if p.vid is not None]
    if len(ports) != 1:
        raise ValueError("Specify --port; detected USB ports: " + ", ".join(ports))
    return ports[0]


def open_port(port):
    device = serial.Serial(port=None, baudrate=115200, timeout=0.1, write_timeout=2)
    device.dtr = False
    device.rts = False
    device.port = port
    try:
        device.open()
        # Some USB adapters reset on open despite inactive control lines. Wait for actual
        # command processing; boot logs alone must never count as a successful command.
        deadline = time.monotonic() + 12
        next_status = 0
        while time.monotonic() < deadline:
            if time.monotonic() >= next_status:
                device.write(b"status\n")
                next_status = time.monotonic() + 1
            line = device.readline().decode("utf-8", errors="replace").strip()
            if line.startswith("wifi=") and " dns=" in line:
                # Drain remaining status lines without getting trapped by continuous logs.
                drain_end = min(deadline, time.monotonic() + 0.35)
                while time.monotonic() < drain_end and device.readline():
                    pass
                return device
        raise RuntimeError("Board did not become ready over USB within 12 seconds")
    except BaseException:
        device.close()
        raise


def exchange(device, command, duration=3, echo=True):
    if any(c in command for c in "\r\n\x00"):
        raise ValueError("Commands cannot contain newlines or NUL")
    encoded = command.encode("utf-8")
    if len(encoded) > 383:
        raise ValueError("Command too long")
    device.write(encoded + b"\n")
    device.flush()
    end = time.monotonic() + duration
    lines = []
    last_line = None
    while time.monotonic() < end:
        raw = device.readline()
        if raw:
            line = raw.decode("utf-8", errors="replace").strip()
            if line:
                if echo:
                    print(line)
                lines.append(line)
                last_line = time.monotonic()
        elif last_line is not None and time.monotonic() - last_line > 0.35:
            break
    if not lines:
        raise RuntimeError("No response from board; close other serial monitors and check the port")
    if any(line.startswith("ERROR") for line in lines):
        raise RuntimeError("Board rejected the command")
    return lines


def status_snapshot(device):
    fields = {}
    for line in exchange(device, "status", echo=False):
        if line.startswith(("wifi=", "flash_status=", "mac=")):
            for token in line.split():
                if "=" in token:
                    key, value = token.split("=", 1)
                    fields[key] = int(value) if value.isascii() and value.isdecimal() else value
    if not all(key in fields for key in ("wifi", "ip", "dns")):
        raise RuntimeError("Incomplete board status; expected wifi, ip and dns fields")
    return fields


def wifi_setup(device):
    ssid = input("2.4 GHz Wi-Fi SSID: ")
    password = getpass.getpass("Wi-Fi password (blank for open network): ")
    if any(c in ssid + password for c in "\r\n\t\x00"):
        raise ValueError("SSID/password cannot contain control characters")
    if not 1 <= len(ssid.encode()) <= 32:
        raise ValueError("SSID must be 1–32 UTF-8 bytes")
    if password and not 8 <= len(password.encode()) <= 63:
        raise ValueError("Password must be 8–63 UTF-8 bytes")
    exchange(device, "wifi " + ssid + "\t" + password)
    password = None
    end = time.monotonic() + 25
    while time.monotonic() < end:
        time.sleep(1)
        lines = exchange(device, "status")
        if any("wifi=connected" in line and "dns=ready" in line for line in lines):
            print("Ready. Use the printed IP as your device's DNS server.")
            return
    raise RuntimeError("Wi-Fi did not connect in 25 seconds. Check credentials and use a 2.4 GHz network.")


def load_domains(device, path):
    domains = set()
    with open(path, encoding="utf-8") as source:
        for number, raw in enumerate(source, 1):
            parts = raw.split("#", 1)[0].split()
            if not parts:
                continue
            if parts[0] in ("0.0.0.0", "127.0.0.1", "::"):
                parts = parts[1:]
            elif len(parts) != 1:
                raise ValueError(f"Line {number}: expected a domain or a hosts-file entry")
            for name in parts:
                name = name.lower().rstrip(".")
                if name in ("localhost", "localhost.localdomain", "broadcasthost"):
                    continue
                labels = name.split(".")
                if not (0 < len(name) <= 253 and name.isascii() and
                        all(0 < len(label) <= 63 and all(c.isalnum() or c in "-_" for c in label)
                            for label in labels)):
                    raise ValueError(f"Line {number}: invalid domain {name!r}; use ASCII/Punycode names")
                domains.add(name)
    lines = exchange(device, "status")
    fields = dict(token.split("=", 1) for line in lines for token in line.split() if "=" in token)
    capacity = int(fields.get("max_domains", 512))
    if len(domains) > capacity:
        raise ValueError(f"File exceeds the board's {capacity}-domain RAM limit; select a smaller list")
    required = sum(len(domain) + 1 for domain in domains)
    byte_capacity = fields.get("max_domain_bytes")
    if byte_capacity is not None and required > int(byte_capacity):
        raise ValueError(f"File requires {required} bytes; exceeds the board's {byte_capacity}-byte RAM text limit; select a smaller list")
    for domain in sorted(domains):
        exchange(device, "block " + domain)
    exchange(device, "status")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", help="USB serial port (auto-detected if exactly one)")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("wifi", help="Prompt for and save Wi-Fi credentials on the board")
    commands.add_parser("shell", help="Interactive USB command prompt")
    status = commands.add_parser("status", help="Read a USB status snapshot (opening USB may reset some boards)")
    status.add_argument("--json", action="store_true", help="Emit one JSON object with numeric counters")
    cmd = commands.add_parser("command", help="Send a firmware command")
    cmd.add_argument("text", nargs="+")
    load = commands.add_parser("load", help="Add a small domain/hosts file to the RAM blocklist")
    load.add_argument("path")
    args = parser.parse_args()
    with open_port(find_port(args.port)) as device:
        if args.action == "wifi":
            wifi_setup(device)
        elif args.action == "status":
            if args.json:
                print(json.dumps(status_snapshot(device)))
            else:
                exchange(device, "status")
        elif args.action == "command":
            exchange(device, " ".join(args.text), duration=6 if args.text[0] == "probe" else 3)
        elif args.action == "load":
            load_domains(device, args.path)
        else:
            try:
                import readline  # Enable history and arrow-key editing for input().
            except ImportError:
                pass
            exchange(device, "help")
            while True:
                try:
                    command = input("esphole> ").strip()
                except EOFError:
                    break
                if command in ("exit", "quit"):
                    break
                if command == "wifi" or command.startswith("wifi "):
                    wifi_setup(device)
                elif command:
                    try:
                        exchange(device, command)
                    except RuntimeError as exc:
                        print(exc, file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, serial.SerialException, OSError) as exc:
        sys.exit(str(exc))
    except KeyboardInterrupt:
        sys.exit(130)
