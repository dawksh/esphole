#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
clang++ -std=c++17 -Wall -Wextra -Werror -fsanitize=address,undefined -g \
  -Ilib/sinkhole tests/test_core.cpp -o build/test_core
./build/test_core
clang++ -std=c++17 -DESP8266 -Wall -Wextra -Werror -fsanitize=address,undefined -g \
  -Ilib/sinkhole tests/test_core.cpp -o build/test_core_esp8266
./build/test_core_esp8266
python3 -m py_compile tools/manage.py
python3 -m unittest discover -s tests -p 'test_*.py'
clang++ -std=c++17 -Wall -Wextra -Werror -fsanitize=address,undefined -g \
  -Ilib/sinkhole tests/test_flash_index.cpp -o build/test_flash_index
python3 tests/test_flash_contract.py build/test_flash_index
if [ -f data/blocklist.bin ] && [ -f build/blocklist-domains.txt ]; then
  ./build/test_flash_index data/blocklist.bin build/blocklist-domains.txt
fi
clang++ -std=c++17 -Wall -Wextra -Werror -fsanitize=address,undefined -g \
  -Ilib/sinkhole tests/test_network_config.cpp -o build/test_network_config
./build/test_network_config
for profile in esp8266 esp32; do
  define=""
  if [ "$profile" = esp8266 ]; then define="-DESP8266"; fi
  clang++ -std=c++17 $define -Wall -Wextra -Werror -fsanitize=address,undefined -g \
    -Itests/stubs -Ilib/sinkhole tests/test_firmware.cpp -o "build/test_firmware_$profile"
  "./build/test_firmware_$profile"
done
