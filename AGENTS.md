# Repository Guidelines

## Project Structure & Module Organization

- `src/main.cpp`: Arduino firmware, DNS forwarding, USB commands, and platform-specific settings storage.
- `lib/sinkhole/`: portable DNS parsing, RAM lists, flash indexing, and settings codecs.
- `tools/`: blocklist generation, USB provisioning, backups, and verification scripts.
- `tests/`: native C++ tests and Python tests; `tests/stubs/` supplies host hardware adapters.
- `data/blocklist.json`: blocklist provenance. Generated binaries, canonical domain lists, and build outputs belong in ignored `data/*.bin`, `build/`, and `.pio/` paths.
- `platformio.ini` and `partitions-esp32.csv`: pinned toolchains, board targets, and flash layout.

## Build, Test, and Development Commands

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
pio run -e esp8266 -e esp32dev  # Build both firmware targets
sh tools/test.sh               # Run native and Python checks
python tools/build_blocklist.py # Generate the bulk blocklist
python tools/manage.py shell   # Open the connected board's USB shell
```

Activate the environment before testing so `python3` uses its dependencies. The default target is ESP8266; `esp32dev` targets classic ESP32, not ESP32-S3.

## Coding Style & Naming Conventions

Use two-space indentation in C++ and four spaces in Python. Follow existing names: C++ `camelCase` functions, `PascalCase` types, and `kConstant` constants; Python `snake_case` functions. Keep reusable parsing and codecs independent of Arduino hardware. Preserve bounded buffers and explicit failure handling. No formatter configuration is present; match surrounding code. Builds enable `-Wall -Wextra`; native tests also enforce `-Werror`.

## Testing Guidelines

Name tests `tests/test_*.cpp` or `tests/test_*.py`. Native tests use assertions, AddressSanitizer, and UndefinedBehaviorSanitizer; Python uses `unittest`. Add behavioral regressions for firmware fixes, including error paths. Run both firmware builds for C++ changes. Generated blocklist artifacts enable additional cross-language checks. Hardware verification is separate and reboots/reconfigures the board.

## Commit & Pull Request Guidelines

Use imperative, prefixed subjects matching history: `fix:`, `feat:`, `refactor:`, `test:`, or `docs:`. Keep independent changes in separate commits. PRs should explain the problem, resulting behavior, validation performed, and affected boards. Link relevant issues and identify persistence or flash-layout changes.

## Security & Configuration

Never commit credentials or flash backups. Preserve saved-settings compatibility and fail-closed handling of unreadable enabled blocklists. Confirm the chip before uploading; close competing serial monitors. Filesystem uploads replace bulk data, while custom RAM rules reset on reboot.
