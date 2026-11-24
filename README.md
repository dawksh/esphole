# ESP-Hole

A small, RAM-resident DNS sinkhole for ESP8266 and ESP32. The USB-connected board in this workspace was identified by esptool as an **ESP8266EX, 4 MB flash**, so the default build targets that chip. An ESP32 build is included.

It returns **NXDOMAIN** for blocked domains and their subdomains, for all DNS record types. Other queries go to `1.1.1.1` over UDP. Domain matching is case-insensitive and respects label boundaries: blocking `ads.example.com` also blocks `pixel.ads.example.com`, but allows `badads.example.com`.

The blocklist, outstanding queries, upstream setting, and counters live in RAM. Custom blocks disappear on reboot; five starter domains are restored. Only Wi-Fi credentials are saved to the board's flash so it can reconnect after power loss. They are not encrypted. The USB setup tool prompts for the password without echoing it or putting it in shell history.

## Set up the connected board

From this directory:

```sh
.venv/bin/python tools/manage.py wifi
```

Enter your **2.4 GHz** network's SSID and password locally. The tool waits for connection and prints the board's IP. Inspect it again with:

```sh
.venv/bin/python tools/manage.py command status
```

Set one test device's DNS server to that IP. For the whole LAN, reserve the board's IP in your router's DHCP settings and advertise it as the DNS server. A secondary public DNS server can bypass blocking. Device/browser encrypted DNS can also bypass it. This firmware provides DNS; it does not route traffic or change router settings.

Check actual DNS responses (replace `BOARD_IP`):

```sh
dig @BOARD_IP ads.example.test A       # NXDOMAIN: built-in test block
dig @BOARD_IP pixel.ads.example.test AAAA  # NXDOMAIN: subdomain, IPv6 query
dig @BOARD_IP example.com A           # Forwarded upstream
```

The `blocked`, `forwarded`, and `answered` counters in `status` should increase. If allowed names fail, check Wi-Fi connectivity and whether the network permits UDP DNS to `1.1.1.1`. You can use a reachable LAN resolver with `command upstream 192.168.1.1`.

## Manage the RAM blocklist

```sh
.venv/bin/python tools/manage.py command block example.org
.venv/bin/python tools/manage.py command check sub.example.org
.venv/bin/python tools/manage.py command unblock example.org
.venv/bin/python tools/manage.py command list
.venv/bin/python tools/manage.py shell
```

Shell commands:

| Command | Effect |
| --- | --- |
| `status` | IP, connection state, free heap, blocklist usage, DNS counters |
| `block DOMAIN` | Add a domain and block its subdomains |
| `unblock DOMAIN` | Remove that exact block; a parent-domain block still applies |
| `check DOMAIN` | Report whether the effective policy blocks it |
| `list` | Print the current sorted blocklist |
| `clear` | Remove every RAM block, including starter domains |
| `defaults` | Add the five starter domains again |
| `upstream IPv4` | Change the upstream resolver until reboot |
| `wifi` | Prompt for credentials through the Python shell |
| `forget-wifi` | Remove saved credentials and disconnect |
| `reboot` | Restart; custom blocks, counters and upstream setting reset |

Import a **small** domain list or hosts file (`0.0.0.0 domain` / `127.0.0.1 domain`):

```sh
.venv/bin/python tools/manage.py load path/to/domains.txt
```

Imports add to the current list. If capacity is reached, already-added entries remain. Storage is bounded by **512 entries / 16 KiB of domain text on ESP8266**, or **1,024 entries / 32 KiB on ESP32**, whichever fills first. Removing entries reclaims space. Use ASCII/Punycode domains, not URLs or adblock filter syntax. Blocking is suffix-based, so prefer a short list of parent domains. The starter list is a demonstration, not a comprehensive ad filter:

```text
doubleclick.net
googlesyndication.com
googleadservices.com
google-analytics.com
ads.example.test
```

Use `--port /dev/cu.usbserial-210` before the subcommand if several USB serial devices are connected. Close other serial monitors first. The Python tool leaves reset lines inactive so successive commands preserve RAM state.

## Build and flash

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pio run -e esp8266
.venv/bin/pio run -e esp8266 -t upload --upload-port /dev/cu.usbserial-210
```

For an actual ESP32, select `-e esp32dev`. The target configurations use pinned PlatformIO platforms with Arduino cores. Both boards use USB serial at 115200 baud. Firmware code is in `src/main.cpp`; the Arduino-independent blocklist and DNS wire parser are in `lib/sinkhole/core.h`.

The original connected board's complete flash is backed up locally in `backups/original-esp8266-4mb.bin` before the first upload. Keep it private: full flash backups can contain credentials from the prior firmware. Restore it to the **same ESP8266** with:

```sh
.venv/bin/esptool --chip esp8266 --port /dev/cu.usbserial-210 --baud 115200 \
  write-flash 0 backups/original-esp8266-4mb.bin
```

## Verification and limits

```sh
sh tools/test.sh
```

Native C++ tests run under AddressSanitizer and UndefinedBehaviorSanitizer. They cover suffix boundaries, normalization, both storage limits, removal/reclamation, A/AAAA questions, NXDOMAIN/SERVFAIL/truncation, EDNS, maximum-length names, malformed packets, and 100,000 randomized packets.

This first version is a **UDP DNS proxy**, with IPv4 transport and up to 6 outstanding upstream queries on ESP8266 (12 on ESP32). It preserves record types (including AAAA), validates upstream address/port/transaction ID/question, and returns SERVFAIL after 2.5 seconds or when the pending table is full. It supports one ordinary uncompressed question and an optional EDNS OPT record, with packets up to 1,232 bytes. Oversized client requests are dropped; oversized replies are marked truncated. **TCP DNS fallback, DNSSEC validation, DNS caching, and DoH/DoT are not implemented**, so lookups that require TCP retry will fail. DNS forwarding needs a Wi-Fi connection; USB blocklist commands work offline.

API references: [ESP8266 UDP API](https://arduino-esp8266.readthedocs.io/en/stable/esp8266wifi/udp-class.html), [ESP32 Wi-Fi API](https://docs.espressif.com/projects/arduino-esp32/en/latest/api/wifi.html), [ESP8266 PlatformIO target](https://docs.platformio.org/en/stable/boards/espressif8266/esp12e.html).
