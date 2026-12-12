#!/usr/bin/env bash
# Run the compiled agent's ignored recovery test against an isolated NetworkManager.
set -euo pipefail
export PROTON_TEST_BINARY
PROTON_TEST_BINARY=$(realpath "${1:?Pass the compiled proton-omarchy-agent test binary}")
test -x "$PROTON_TEST_BINARY"
export PROTON_TEST_PARENT_NETNS
PROTON_TEST_PARENT_NETNS=$(readlink /proc/self/ns/net)

timeout 45 unshare -Urnm bash -eu <<'NAMESPACE'
test "$(readlink /proc/self/ns/net)" != "$PROTON_TEST_PARENT_NETNS"
mount --make-rprivate /
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /var/lib/NetworkManager
mount -t tmpfs tmpfs /etc/NetworkManager
mkdir -p /run/proton-recovery-test /run/NetworkManager /etc/NetworkManager/system-connections
cat >/etc/NetworkManager/NetworkManager.conf <<'CONFIG'
[main]
dns=none
rc-manager=unmanaged
auth-polkit=false
[connectivity]
enabled=false
CONFIG
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/proton-recovery-test/dbus
export XDG_RUNTIME_DIR=/run/proton-recovery-test
export USER=root
dbus-daemon --session --address="$DBUS_SYSTEM_BUS_ADDRESS" --fork --print-pid >/run/proton-recovery-test/bus.pid
NetworkManager --no-daemon --log-level=WARN >/run/proton-recovery-test/nm.log 2>&1 &
nm_pid=$!
trap 'kill "$nm_pid" "$(cat /run/proton-recovery-test/bus.pid)" 2>/dev/null || true' EXIT
for _ in {1..30}; do
    if nmcli -t general status >/dev/null 2>&1; then break; fi
    sleep .2
done
ip link add pvtest0 type dummy
ip addr add 198.51.100.2/24 dev pvtest0
ip link set pvtest0 up
ip route add default via 198.51.100.1 dev pvtest0 metric 600
if ! "$PROTON_TEST_BINARY" native_backend::network::tests::recovery_retains_the_standard_block_until_explicit_stop --exact --ignored; then
    cat /run/proton-recovery-test/nm.log
    exit 1
fi
NAMESPACE
