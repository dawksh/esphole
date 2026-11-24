#!/usr/bin/env python3
"""Verify MAC display and persisted network settings on a connected, provisioned ESP.

Temporarily uses its current DHCP address as static, tests reboot, then restores DHCP.
"""
import argparse
import contextlib
import io
from pathlib import Path
import struct
import time

from manage import exchange, find_port, open_port


def fields(lines):
    return dict(token.split("=", 1) for line in lines for token in line.split() if "=" in token)


def run(device, command, expected, duration=3):
    lines = exchange(device, command, duration)
    if not any(expected in line for line in lines):
        raise RuntimeError(f"Unexpected response to {command!r}; expected {expected!r}")
    return lines


def connected(device, mode, address=None):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        result = fields(exchange(device, "status"))
        if (result.get("wifi") == "connected" and result.get("dns") == "ready" and
                result.get("ip_mode") == mode and result.get("wifi_saved") == "yes" and
                (address is None or result.get("ip") == address)):
            return result
        time.sleep(0.5)
    raise RuntimeError(f"Wi-Fi did not reconnect in {mode} mode")


def resave_wifi(device, backup):
    # Reuse this board's private ESP8266 snapshot without printing credentials.
    data = backup.read_bytes()
    if len(data) != 0x400000 or struct.unpack_from("<I", data, 0x3FB000)[0] != 0x45534831:
        raise RuntimeError("Backup does not contain the expected ESP8266 Wi-Fi record")
    ssid = data[0x3FB004:0x3FB025].split(b"\0", 1)[0].decode("utf-8")
    password = data[0x3FB025:0x3FB065].split(b"\0", 1)[0].decode("utf-8")
    if not 1 <= len(ssid.encode()) <= 32 or (password and not 8 <= len(password.encode()) <= 63):
        raise RuntimeError("Backup Wi-Fi record has invalid lengths")
    if any(char in ssid + password for char in "\r\n\t\0"):
        raise RuntimeError("Backup Wi-Fi record contains unsupported control characters")
    with contextlib.redirect_stdout(io.StringIO()):
        lines = exchange(device, "wifi " + ssid + "\t" + password)
    if not any("credentials saved to flash" in line for line in lines):
        raise RuntimeError("Board did not acknowledge saving Wi-Fi credentials")
    print("PASS: Wi-Fi credentials re-saved locally without logging them")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port")
    parser.add_argument("--credentials-backup", type=Path, help="Optional private ESP8266 snapshot to test re-saving existing credentials")
    args = parser.parse_args()
    with open_port(find_port(args.port)) as device:
        initial = fields(exchange(device, "status"))
        if initial.get("ip_mode") != "dhcp" or initial.get("wifi_saved") != "yes":
            raise RuntimeError("This test requires initial DHCP mode and saved Wi-Fi credentials")
        initial = connected(device, "dhcp")
        mac = initial["mac"]
        run(device, "mac", mac)
        run(device, "wifi status", "wifi_saved=yes")
        network = fields(run(device, "ip", "mode=dhcp"))
        address, gateway, mask = network["current_ip"], network["gateway"], network["subnet"]
        # Rejecting a bad address must leave saved mode and connectivity unchanged.
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                exchange(device, "ip static 192.168.1.256 192.168.1.1 255.255.255.0")
            except RuntimeError:
                pass
            else:
                raise RuntimeError("Invalid static address was accepted")
        connected(device, "dhcp", address)
        try:
            run(device, f"ip static {address} {gateway} {mask}", "settings saved to flash")
            connected(device, "static", address)
            run(device, "ip", f"saved_ip={address}")
            if args.credentials_backup:
                resave_wifi(device, args.credentials_backup)
                connected(device, "static", address)
            run(device, "reboot", "Rebooting")
            time.sleep(2)
            restored = connected(device, "static", address)
            if restored.get("mac") != mac or restored.get("ip_settings") != "saved":
                raise RuntimeError("Saved static configuration was not restored")
            run(device, "probe ads.example.test", "rcode=3", 6)
            run(device, "probe example.com", "rcode=0", 6)
        finally:
            run(device, "ip dhcp", "settings saved to flash")
            connected(device, "dhcp")
        run(device, "reboot", "Rebooting")
        time.sleep(2)
        connected(device, "dhcp")
        run(device, "wifi status", "wifi_saved=yes")
        run(device, "mac", mac)
    print("PASS: MAC, rejected invalid settings, static and DHCP persistence, saved Wi-Fi reconnection, DNS operation")


if __name__ == "__main__":
    main()
