# Architecture review

Date: 2026-11-24. Scope: whole repo (~2.2k lines), weighted toward the most-changed files: `src/main.cpp`, `tools/manage.py`, `lib/sinkhole/*`.

The goal is finding **deepening opportunities**: places where a lot of behaviour could sit behind a small interface, in one place, and be tested through that interface.

Terms used:
- **module**: anything with an interface and an implementation.
- **interface**: everything a caller must know to use the module.
- **deep / shallow**: a deep module hides a lot of behaviour behind a small interface; a shallow one has an interface nearly as big as its implementation.
- **seam**: the place where a module's interface lives, where behaviour can be swapped.
- **adapter**: a concrete thing that fills a seam.
- **locality**: changes and bugs concentrate in one place.
- **leverage**: callers get more behaviour per unit of interface they learn.

## Summary

`lib/sinkhole/` already holds deep, well-tested modules:
- `DomainList` (`core.h`)
- `FlashBlocklist` (`flash_index.h`): ~130 lines behind `load` / `blocked` / `fault`
- the IP-settings codec (`network_config.h`)

The friction is in `src/main.cpp`. It holds three real modules with no seam: DNS forwarding, the block/allow policy, and saved settings. It also holds the serial console. Two formats are restated by hand in Python: the console text and the flash blocklist file.

| # | Candidate | Strength | Dependency category |
|---|---|---|---|
| 1 | Deepen the DNS forwarding session | Strong | ports & adapters |
| 2 | One block/allow policy module | Strong | in-process |
| 3 | Deepen the saved-settings store | Strong | ports & adapters |
| 4 | One USB console protocol per language | Worth exploring | in-process; serial port is mocked |
| 5 | Pin the flash blocklist format across Python and C++ | Worth exploring | local-substitutable |
| 6 | Gather leftover platform `#ifdef`s | Speculative | in-process |

**Top recommendation: #2.** It is the smallest in-process change, and the existing `MemoryReader` test helper already covers the fault path. It also removes the fault-check disagreement behind the first correctness flag below, and gives #1 a single answer to call once forwarding moves out of `main.cpp`.

## Candidates

### 1. Deepen the DNS forwarding session (Strong)

**Files:**
- `src/main.cpp:160–167`: `Pending` table
- `src/main.cpp:178–200`: `sendClient`, `fail`, `cancelPending`, `applyBlocksToPending`
- `src/main.cpp:217–308`: `processClient`, `handleUpstream`
- `src/main.cpp:358–402`: `expirePending`, `probe`

**Problem:** the query lifecycle sits on Arduino globals (`WiFiUDP`, `millis`, `random32`), so none of it is tested. That lifecycle covers ID choice, reply matching, timeouts, truncation, the EDNS buffer-size rewrite and error codes. `probe` fakes a second transport: `sendClient` treats port 0 as a marker.

**Solution:** move the pending table and its lifecycle into a module in `lib/sinkhole`. `main.cpp` keeps the socket reads and a WiFiUDP adapter, and `probe` becomes a second adapter.

**Wins:**
- Locality: every query-lifecycle rule in one file.
- Leverage: `probe` and the socket loop share one entry point.
- Tests: timeouts, ID collisions and mismatched replies become testable natively.
- The seam is real: UDP and probe are two adapters.

### 2. One block/allow policy module (Strong)

**Files:**
- `src/main.cpp:38`: `flashEnabled`
- `src/main.cpp:56–59`: `policyBlocked`
- `src/main.cpp`: fault checks at 198, 230–234, 437, 444–445
- The suffix walk, written three times: `lib/sinkhole/core.h:75–86`, `lib/sinkhole/flash_index.h:67–78`, `tests/test_flash_index.cpp:110–115`

**Problem:** "blocked, allowed, or can't tell" is a three-way answer split across three places: a yes/no function, a global flag and a separate `fault()` call. Each caller rebuilds the combination, and the three callers already disagree: `applyBlocksToPending` skips the fault check.

**Solution:** one policy module returns the three-way answer (allow / block / fault). The suffix walk is written once.

**Wins:**
- Locality: precedence is stated once.
- Leverage: three callers get one answer.
- Tests: the existing `MemoryReader` covers the fault path.

### 3. Deepen the saved-settings store (Strong)

**Files:**
- `src/main.cpp:62–150`: load/save for IP settings and Wi-Fi, with an `#ifdef ESP8266` at 75, 96, 111 and 135
- `src/main.cpp`: "load Wi-Fi, connect, wipe" written twice, at 331–336 and 522–527
- `lib/sinkhole/network_config.h:13`: `kIpEepromOffset`
- `tools/test_network_device.py:42–45`: the Wi-Fi record layout, restated in Python

**Problem:** the storage layout is known in three places, and every function repeats the ESP8266/ESP32 split. The two platforms already behave differently when storage won't open.

**Solution:** one store reads and writes both records. Encoding stays pure, next to `encodeIpConfig`. EEPROM (ESP8266) and Preferences (ESP32) become adapters that own their own offsets and keys.

**Wins:**
- Storage `#ifdef` sites: 4 → 1.
- Tests: storage states become testable without hardware.
- Locality: the Wi-Fi record layout lives in one place.

### 4. One USB console protocol per language (Worth exploring)

**Files:**
- `src/main.cpp`:
  - `command()` at 404–484
  - status line at 202
  - `serialLine[384]` at 172
  - IPv4 check for `upstream` at 460
- `tools/manage.py:36, 49, 76–81, 109`
- `tools/test_network_device.py:16, 46–49, 52, 82, 96`

**Problem:** the console text is an interface between C++ and Python, but its rules exist in 2–3 copies: key=value parsing, Wi-Fi rules, success strings, the line limit. Command parsing writes straight to `Serial`, so it can't be tested. There are two IPv4 parsers: `IPAddress::fromString` and `parseIpv4`.

**Solution:**
- Firmware: a pure parse/validate step, with actions staying in `main.cpp`.
- Python: protocol helpers in `manage.py`, imported by the device test.

### 5. Pin the flash blocklist format across Python and C++ (Worth exploring)

**Files:**
- `tools/build_blocklist.py:23–43, 81–85`
- `lib/sinkhole/flash_index.h:7–22, 39–43`
- `tools/manage.py:94–114`: a third hosts-file parser
- `tools/test.sh:15–19`

**Problem:** Python and C++ must agree byte-for-byte on the hash, the header and the name rules, but no always-on test proves it. Name normalisation already differs: Python strips `www.`, the firmware does not.

**Solution:** commit a small reference file built from a fixed list of names, and test it from both sides. `manage.py load` reuses `build_blocklist.parse_source`.

### 6. Gather leftover platform `#ifdef`s (Speculative)

**Files:** `src/main.cpp:22, 42, 152, 278, 290, 508, 515, 543`.

Fold these into #1 and #3 instead. A standalone platform module would fail the deletion test: deleting it would just move the one-liners back, so it adds nothing.

## Correctness flags (reported only, not fixed)

- `src/main.cpp:198`: the pending re-check skips `fault()`. If a flash read fails during a re-check, in-flight queries are forwarded instead of failing closed. Confirmed in code.
- `src/main.cpp:83`: on ESP32, the read-only `prefs.begin` fails on first boot because the namespace doesn't exist yet (`ESP_ERR_NVS_NOT_FOUND`; see [ESP-IDF NVS](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/storage/nvs_flash.html) and [Preferences.cpp](https://github.com/espressif/arduino-esp32/blob/master/libraries/Preferences/src/Preferences.cpp)). So ESP32 cannot tell "never saved" apart from "storage broken"; both report `default`. ESP8266 reports `unavailable`.
- `src/main.cpp:230–234`: while the flash list is faulted, allowlisted domains get SERVFAIL. Is that intended?
- `src/main.cpp:460`: `IPAddress::fromString` may accept input that `parseIpv4` rejects. Unverified.
- `tools/manage.py:111–114`: `load` checks the domain count only, not the byte budget. It aborts partway on the first `ERROR`.

## Open questions for #2 and #3

Each question needs a decision before planning starts.

1. **Fault vs allowlist:**
   - (a) keep "fault fails everything"
   - (b) the allowlist wins over a fault
2. **Pending re-check gap (`main.cpp:198`):**
   - (a) fix it inside #2
   - (b) separate one-line fix first
   - (c) leave it
3. **What the policy module owns:**
   - (a) the lists and the on/off flag, with commands mutating through it
   - (b) the decision only; `main.cpp` keeps the state
4. **Merge the duplicated suffix walk and normalize once:**
   - (a) in scope
   - (b) out of scope
5. **Saved-settings layout on existing devices:**
   - (a) freeze it byte-for-byte
   - (b) a new versioned Wi-Fi record with checksum, plus migration
6. **ESP32 storage-state reporting:**
   - (a) read-write open, so storage states are reported accurately
   - (b) accept the difference and document it
   - (c) out of scope
7. **What the settings store owns:**
   - (a) load and save only
   - (b) also `ipConfig`, `ipStorageState` and `wifiSaved`
8. **Tests:**
   - (a) native tests for each
   - (b) refactor only
9. **Order:**
   - (a) #2 then #3, as separate changes
   - (b) #3 first
   - (c) one combined change

Waiting on these answers:
- Whether `tools/test_network_device.py` changes depends on Q5.
- What the policy returns to each caller depends on Q1 and Q3.
