#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
test_directory=$(mktemp -d /tmp/esp-ts-tests.XXXXXX)
test_binary="$test_directory/tests"
wireguard_object="$test_directory/wireguard.o"
trap 'rm -rf "$test_directory"' EXIT
# Keep strict warnings for application code; these two warnings are already
# present in the vendored WireGuard base64/cookie functions.
cc -std=c11 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -g \
  -fsanitize=address,undefined -fno-omit-frame-pointer -ffunction-sections -fdata-sections \
  -Itests/host_lwip -Icomponents/wireguard_lwip/src \
  -c components/wireguard_lwip/src/wireguard.c -o "$wireguard_object"
for vendor_source in nacl_box x25519; do
  cc -std=c11 -Wall -Wextra -Werror -Wno-unused-function -g \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Icomponents/microlink/src -c "components/microlink/src/$vendor_source.c" -o "$test_directory/$vendor_source.o"
done
cc -std=c11 -Wall -Wextra -Werror -Wno-misleading-indentation -g \
  -fsanitize=address,undefined -fno-omit-frame-pointer -pthread \
  -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -Icomponents/router_policy/include -Icomponents/json -Icomponents/microlink/include -Imain \
  -Itests/host_lwip -Icomponents/wireguard_lwip/src \
  tests/test_policy.c components/router_policy/router_policy.c \
  components/router_policy/control_frames.c components/json/cJSON.c \
  tests/test_derp_map.c components/microlink/src/ml_derp_map.c \
  tests/test_peer_patch.c components/microlink/src/ml_peer_patch.c \
  tests/test_dns.c main/dns_protocol.c \
  tests/test_derp_frames.c components/microlink/src/ml_derp_frames.c \
  tests/test_wireguard_state.c "$wireguard_object" components/wireguard_lwip/src/crypto.c \
  -Icomponents/microlink/src tests/test_disco_box.c "$test_directory/nacl_box.o" "$test_directory/x25519.o" \
  -o "$test_binary"
ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}" "$test_binary"
