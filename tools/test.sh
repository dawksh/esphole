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
