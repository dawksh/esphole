# ESP-Hole

A DNS sinkhole for ESP8266 and ESP32 with a large flash blocklist and small RAM overrides. The USB-connected board in this workspace was identified by esptool as an **ESP8266EX, 4 MB flash**, so the default build targets that chip. An ESP32 build is included.

It returns **NXDOMAIN** for blocked domains and their subdomains, for all DNS record types. Other queries go to `1.1.1.1` over UDP. Domain matching is case-insensitive and respects label boundaries: blocking `ads.example.com` also blocks `pixel.ads.example.com`, but allows `badads.example.com`.

The downloaded bulk blocklist lives in LittleFS flash and survives reboot. Custom blocks, allow exceptions, outstanding queries, the upstream setting, and counters live in RAM. Five starter blocks are restored on reboot. Wi-Fi credentials and IP settings are saved separately in flash so the board reconnects after power loss; credentials are not encrypted. USB setup prompts for the password without echoing it or putting it in shell history.

## Large blocklist

The default sources are the same ones used by [M-Abozaid/esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock/blob/main/tools/build_blocklist.py):

- [StevenBlack base hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts)
- [HaGeZi Multi Light](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt)

The first downloaded snapshot contains **137,062 domains**, taking **685,342 bytes** including the file header. Download dates, source checksums, entry counts, hash collisions, and the artifact checksum are recorded in [data/blocklist.json](data/blocklist.json). Counts change as the upstream lists change. The generated binary is excluded from Git; rebuild it with:

```sh
.venv/bin/python tools/build_blocklist.py
.venv/bin/pio run -e esp8266 -t uploadfs --upload-port /dev/cu.usbserial-210
```

The builder accepts explicit source URLs or local domain/hosts/basic Adblock files after the output path. It rejects failed/empty downloads, IP addresses, and unsupported filter syntax. Downloads complete before replacing the current artifact. Adblock `@@` rules remove exact entries during the build; use the device's RAM `allow` command for exceptions to parent-domain blocking.

An optional larger profile uses the reference project's documented **StevenBlack fakenews/gambling/porn/social + HaGeZi Ultimate** sources. This also blocks social/messaging sites; enable it explicitly:

```sh
.venv/bin/python tools/build_blocklist.py --aggressive
```

The bulk file stores sorted **40-bit FNV-1a fingerprints**, five bytes per entry. The firmware validates the version, length, CRC32, capacity, and strict sort order before enabling it. A sparse index and membership cache occupy **4,768 bytes** in the native test build; the rest stays in flash. Both searches cover their complete range, without truncating large buckets. The format supports **600,000 entries** (3,000,032 bytes); both board builds allocate approximately 3 MB of filesystem space with one application slot. Other filesystem files consume some of that space. A lookup read failure returns SERVFAIL instead of silently bypassing the bulk list.

Fingerprints can collide: an unlisted name sharing a hash with a blocked name can be blocked too. The current snapshot has no collisions among its source domains; this does not guarantee that unrelated query names never collide. Names cannot be reconstructed from hashes. The builder saves the canonical domain names in `build/blocklist-domains.txt` on the computer.

## Set up the connected board

From this directory:

```sh
.venv/bin/python tools/manage.py wifi
```

Enter your **2.4 GHz** network's SSID and password locally. The tool waits for connection and prints the board's IP. Inspect it again with:

```sh
.venv/bin/python tools/manage.py command status
```

Wi-Fi setup saves credentials on the **ESP itself**, not on the computer. On every restart or power cycle the firmware reads those credentials and reconnects automatically. Check `wifi_saved=yes` in `status`, or run `wifi status` in the USB shell. Passwords are never printed. Existing saved credentials are compatible with this firmware; an update does not require entering them again. `forget-wifi` explicitly removes them while preserving IP settings.

### MAC address and persistent IP settings

Open one USB shell:

```sh
.venv/bin/python tools/manage.py shell
```

Then use:

```text
mac
ip
wifi status
```

`mac` prints the station MAC for a router reservation. `ip` shows the MAC, current IP/gateway/subnet, saved address mode, and whether credentials are saved. `status` also includes `mac`, `ip_mode`, `wifi_saved`, and uptime.

The default is **DHCP**, which works with a router reservation and lets the router manage addresses. To assign a static address on the ESP itself instead, save the full local network configuration:

```text
ip static 192.168.1.37 192.168.1.1 255.255.255.0
```

This validates and saves the address, gateway, and subnet mask to flash, then reconnects using the saved Wi-Fi credentials. The choice survives restarts and power loss. Reserve or exclude that same address in the router's DHCP pool and use it as the router's LAN/DHCP DNS address. Client devices stay on automatic DNS; no computer-specific override is needed.

To return to router-assigned addresses:

```text
ip dhcp
```

DHCP mode is also saved persistently. `ip` and `ip static ...` work before Wi-Fi setup; changing network mode with no saved credentials stores the choice for later. If moving to another Wi-Fi network, use `ip dhcp` or enter static values appropriate for that network. Invalid addresses, network/broadcast addresses, noncontiguous masks, and gateway addresses outside the chosen subnet are rejected before saving. Saved IP records include a version and checksum; a damaged record is reported and defaults to DHCP.

`ip_settings` distinguishes `default` (no saved IP record), `saved`, `invalid` (bad record type, length or content), and `unavailable` (storage could not be opened/read). ESP32 reads NVS without creating a first-boot namespace or changing saved credentials; its existing IP record format is preserved. Invalid or unavailable settings use DHCP.

Use a **router-wide deployment** and leave clients on automatic DNS:

1. Reserve the board's address in the router's DHCP reservation/static lease settings. The connected board is `ec:fa:bc:df:93:09`; its current address is `192.168.1.37`.
2. In **LAN / DHCP Server**, set the DNS server distributed to clients (DHCP option 6) to `192.168.1.37`. Leave secondary DNS blank; if the router requires a value and accepts duplicates, use the same address. A public secondary can bypass blocking.
3. Save and reconnect devices to Wi-Fi or renew their DHCP leases. Existing leases can retain the previous DNS addresses until renewal. A WAN/Internet DNS setting alone might not update the DNS addresses distributed by the LAN DHCP server.
4. Verify `dig dakshk.xyz` without an explicit `@server`; the server should be the ESP and the result NXDOMAIN while that custom block is active. The built-in `ads.example.test` block is a stable alternative for testing.

Some routers distribute their own LAN address as a DNS proxy instead. For that configuration, point the router's DNS forwarder at ESP-Hole and keep the ESP's upstream on an independent resolver such as `1.1.1.1`, to avoid a forwarding loop. DHCP-based deployment applies to clients accepting the router's DNS settings; manually configured DNS, VPN overrides, and encrypted DNS can bypass it. This firmware provides DNS; it does not route traffic or change router settings. Avoid persistent DNS overrides on individual computers for the normal deployment.

Check actual DNS responses (replace `BOARD_IP`):

```sh
dig @BOARD_IP ads.example.test A       # NXDOMAIN: built-in test block
dig @BOARD_IP pixel.ads.example.test AAAA  # NXDOMAIN: subdomain, IPv6 query
dig @BOARD_IP example.com A           # Forwarded upstream
```

The `blocked`, `forwarded`, and `answered` counters in `status` should increase. If allowed names fail, check Wi-Fi connectivity and whether the network permits UDP DNS to `1.1.1.1`. You can use a reachable LAN resolver with `command upstream 192.168.1.1`.

If `dig @BOARD_IP ... +time=2 +tries=1` times out, compare `status` before and after the lookup in the **same open USB shell**. Check `wifi=connected`, the current `ip`, and `dns=ready`. If `queries` stays unchanged, the request has not reached the DNS handler; changing the blocklist or clearing DNS caches will not fix that reachability issue. USB `probe` commands also increment `queries`, so avoid running one during the comparison.

On macOS, applications can be denied access to LAN devices even when public DNS works. Use Apple's Terminal.app for the direct lookup, or enable the app running your terminal under **System Settings → Privacy & Security → Local Network**. Apple's [local network privacy documentation](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy#macOS-considerations) explains that tools launched from Terminal are automatically allowed, while tools launched by other apps inherit that app's access. A Network.framework path reason of `localNetworkDenied` confirms this restriction for the process doing the test. If the app is allowed and requests still do not arrive, check guest Wi-Fi/client isolation and that both devices are on the same LAN.

Once direct lookups work, check `scutil --dns` on macOS to confirm the system actually uses the ESP address. Manual public resolvers, VPN DNS overrides, and browser DNS-over-HTTPS can bypass the blocker. A previously resolved site can also remain reachable through DNS caches and existing browser connections.

## Manage blocking over USB

```sh
.venv/bin/python tools/manage.py command block example.org
.venv/bin/python tools/manage.py command check sub.example.org
.venv/bin/python tools/manage.py command unblock example.org
.venv/bin/python tools/manage.py command allow needed.example.org
.venv/bin/python tools/manage.py command list
.venv/bin/python tools/manage.py shell
```

Shell commands:

| Command | Effect |
| --- | --- |
| `status` | IP, connection state, free heap, RAM usage, flash list status/count, lookup/cache and DNS counters |
| `mac` | Print the ESP's station MAC address for a router reservation |
| `ip` | Show current address/gateway/subnet and saved DHCP/static mode |
| `ip static ADDRESS GATEWAY SUBNET` | Save static IP settings and reconnect using saved Wi-Fi credentials |
| `ip dhcp` | Save DHCP mode and reconnect using saved Wi-Fi credentials |
| `wifi status` | Show connection and saved-credential state; never print the password |
| `block DOMAIN` | Add a domain and block its subdomains |
| `unblock DOMAIN` | Remove that exact RAM block; bulk/parent blocks can still apply |
| `allow DOMAIN` | Allow a domain and its subdomains, overriding both RAM and flash blocks until reboot |
| `unallow DOMAIN` | Remove a RAM allow exception |
| `check DOMAIN` | Report whether the effective policy blocks it |
| `probe DOMAIN` | Inject an A query into the server's packet handler; report RCODE, answers and elapsed time. Allowed queries use the real upstream UDP socket. This does not test receiving LAN packets. |
| `list` | Print custom RAM blocks, flash count, and RAM exceptions |
| `clear` | Remove RAM blocks, including starter domains; the bulk list and exceptions remain |
| `defaults` | Add the five starter domains again |
| `flash off` / `flash on` | Disable/re-enable bulk blocking until reboot |
| `upstream IPv4` | Change the upstream resolver until reboot |
| `wifi` | Prompt for credentials through the Python shell |
| `forget-wifi` | Remove saved Wi-Fi credentials and disconnect; preserve IP settings |
| `reboot` | Restart; custom blocks, exceptions, counters and upstream setting reset; bulk list remains |

`upstream` requires four nonempty decimal octets, each one to three digits in the range 0–255. Loopback, multicast/reserved first octets, zero-network addresses and the ESP's own address are rejected. Invalid input leaves the current resolver and outstanding queries unchanged.

Import a **small** domain list or hosts file (`0.0.0.0 domain` / `127.0.0.1 domain`):

```sh
.venv/bin/python tools/manage.py load path/to/domains.txt
```

`manage.py load` imports small lists into RAM; use `build_blocklist.py` for large lists in flash. RAM imports add to existing custom blocks. If capacity is reached, already-added entries remain. Custom storage is bounded by **512 entries / 16 KiB of text on ESP8266**, or **1,024 entries / 32 KiB on ESP32**. Exceptions have a separate **32-entry / 2 KiB** budget. Removing entries reclaims space. Use ASCII/Punycode domains. The five RAM starter domains are:

```text
doubleclick.net
googlesyndication.com
googleadservices.com
google-analytics.com
ads.example.test
```

Use `--port /dev/cu.usbserial-210` before the subcommand if several USB serial devices are connected. Close other serial monitors first. The tool leaves reset lines inactive and waits for a status response before sending your command. Some adapters still reset on open; use one `shell` session when editing RAM state on those adapters.

## Build and flash

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python tools/build_blocklist.py
.venv/bin/pio run -e esp8266
.venv/bin/pio run -e esp8266 -t upload --upload-port /dev/cu.usbserial-210
.venv/bin/pio run -e esp8266 -t uploadfs --upload-port /dev/cu.usbserial-210
```

For an actual ESP32, select `-e esp32dev` in both upload commands. The target configurations use pinned PlatformIO platforms with Arduino cores. Both boards use USB serial at 115200 baud. Firmware code is in `src/main.cpp`; the portable DNS/RAM policy and flash index are in `lib/sinkhole/`. Filesystem uploads replace bulk data; saved Wi-Fi credentials are outside that partition.

The original connected board's complete flash is backed up locally in `backups/original-esp8266-4mb.bin` before the first upload. Keep it private: full flash backups can contain credentials from the prior firmware. Restore it to the **same ESP8266** with:

```sh
.venv/bin/esptool --chip esp8266 --port /dev/cu.usbserial-210 --baud 115200 \
  write-flash 0 backups/original-esp8266-4mb.bin
```

## Verification and limits

```sh
sh tools/test.sh
```

An optional hardware test checks the MAC command, rejects an invalid IP, saves the currently assigned address as static, reboots to verify persistence, then restores DHCP and reboots again. It requires saved Wi-Fi credentials and an initially DHCP-configured board; close other USB shells first:

```sh
.venv/bin/python tools/test_network_device.py --port /dev/cu.usbserial-210
```

Native C++ tests run under AddressSanitizer and UndefinedBehaviorSanitizer. They cover suffix boundaries, normalization, both RAM limits, removal/reclamation, A/AAAA questions, NXDOMAIN/SERVFAIL/truncation, EDNS, maximum-length names, malformed packets, and 100,000 randomized packets per RAM profile. Flash tests exhaustively check membership through 600,000 entries, boundary buckets, checksum/sort/header corruption, failed reads, and cache behavior. When generated artifacts are present, tests also check every downloaded domain and its subdomains, plus 10,000 unlisted names. Network-setting tests cover strict IPv4 parsing, subnet/gateway validation, DHCP/static serialization, checksum corruption, and unsupported record versions. Python tests verify source parsing and the bulk-list binary format.

This first version is a **UDP DNS proxy**, with IPv4 transport and up to 6 outstanding upstream queries on ESP8266 (12 on ESP32). It preserves record types (including AAAA), validates upstream address/port/transaction ID/question, and returns SERVFAIL after 2.5 seconds or when the pending table is full. It supports one ordinary uncompressed question and an optional EDNS OPT record, with packets up to 1,232 bytes. Oversized client requests are dropped; oversized replies are marked truncated. **TCP DNS fallback, DNSSEC validation, DNS caching, and DoH/DoT are not implemented**, so lookups that require TCP retry will fail. DNS forwarding needs a Wi-Fi connection; USB blocklist commands work offline.

While bulk filtering is enabled, an invalid or unreadable flash index fails DNS closed, including RAM allow exceptions and outstanding queries. Pending clients receive SERVFAIL, and later upstream replies for cancelled queries are ignored. A failed read during `flash on` is reported as an error. Explicitly using `flash off` bypasses the bulk index while retaining RAM rules.

Native firmware regression tests compile `src/main.cpp` for both board profiles with host adapters for sockets, flash and other hardware. They exercise pending-query rechecks, injected flash-read failures, stale upstream replies and explicit bulk-filter bypass without connecting to a physical board.

These tests also cover upstream-command rejection without state changes, saved-IP compatibility on both profiles, and ESP32 NVS missing/open/read/type/length error handling.

API references: [ESP8266 UDP API](https://arduino-esp8266.readthedocs.io/en/stable/esp8266wifi/udp-class.html), [ESP32 Wi-Fi API](https://docs.espressif.com/projects/arduino-esp32/en/latest/api/wifi.html), [ESP8266 PlatformIO target](https://docs.platformio.org/en/stable/boards/espressif8266/esp12e.html).
