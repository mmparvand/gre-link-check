#!/usr/bin/env bash
set -euo pipefail

fail() { printf '%s\n' "$*" >&2; exit 1; }
(( EUID == 0 )) || fail 'Run this script with sudo or as root.'

read -rp 'Role (iran, foreign, or mother): ' role
case "$role" in iran|foreign|mother) ;; *) fail 'Unknown role.' ;; esac
read -rp 'Iran IPv4 address: ' iran
read -rp 'Foreign IPv4 address: ' foreign
[[ "$iran" =~ ^[0-9.]+$ && "$foreign" =~ ^[0-9.]+$ ]] || fail 'Use IPv4 addresses.'
[[ "$iran" != "$foreign" ]] || fail 'Use two different IPv4 addresses.'
read -rp 'Test TCP/UDP port [49347]: ' port
port=${port:-49347}
[[ "$port" =~ ^[1-9][0-9]{3,4}$ ]] && (( port >= 1024 && port <= 65535 )) ||
    fail 'Use a port from 1024 through 65535.'
interface=any
if [[ "$role" == mother ]]; then
    read -rp 'WAN interface [any]: ' interface
    interface=${interface:-any}
fi

required=(curl python3 tcpdump)
rpm=(curl python3 tcpdump)
deb=(curl python3 tcpdump)
if [[ "$role" != mother ]]; then
    required+=(ip ping iperf3)
    rpm+=(iproute iputils iperf3)
    deb+=(iproute2 iputils-ping iperf3)
fi
for program in "${required[@]}"; do
    if ! command -v "$program" >/dev/null; then
        if command -v dnf >/dev/null; then
            dnf install -y "${rpm[@]}"
        elif command -v apt-get >/dev/null; then
            apt-get update
            apt-get install -y "${deb[@]}"
        else
            fail "Install $program with your package manager, then rerun this script."
        fi
        break
    fi
done

python3 - "$iran" "$foreign" <<'PY'
import ipaddress
import sys
try:
    for value in sys.argv[1:]:
        ipaddress.IPv4Address(value)
except ValueError as error:
    raise SystemExit(str(error))
PY

dir=$(mktemp -d "$PWD/link-check-${role}.XXXXXX")
base=https://raw.githubusercontent.com/mmparvand/gre-link-check/1cf505ca040209d3cae83023d1759ad601eee983
curl --proto '=https' -fsSL --retry 2 --max-time 30 "$base/gre-check.py" -o "$dir/gre.py"
printf '%s  %s\n' 7df34dc63eb58e7bfca994033a45eeef8d50549b62c4623b23a3a29a9dca838f "$dir/gre.py" |
    sha256sum -c --status || fail 'The GRE diagnostic download failed its SHA-256 check.'

capture_pid=
gre_pid=
server_pid=
probe_pid=
stop() {
    if [[ -n "${1:-}" ]]; then
        kill -TERM "$1" 2>/dev/null || true
        wait "$1" 2>/dev/null || true
    fi
}
finish() {
    status=$?
    set +e
    stop "$probe_pid"
    stop "$server_pid"
    stop "$gre_pid"
    stop "$capture_pid"
    {
        printf 'Role: %s | Iran: %s | Foreign: %s | TCP/UDP port: %s\n' "$role" "$iran" "$foreign" "$port"
        for section in gre tcp udp ipip iperf-server wire; do
            if [[ -f "$dir/$section.txt" ]]; then
                printf '\n--- %s ---\n' "$section"
                cat "$dir/$section.txt"
            fi
        done
    } >"$dir/report.txt"
    printf 'Report: %s/report.txt\n' "$dir"
    exit "$status"
}
trap finish EXIT
trap 'exit 130' INT TERM

filter="ip and host $iran and host $foreign and ((ip proto 4 and ip[40:4] = 0x49504950) or (tcp port $port and (tcp[13] & 6 != 0)) or udp port $port)"
tcpdump -nn -l -tt -i "$interface" "$filter" >"$dir/wire.txt" 2>&1 &
capture_pid=$!
seconds=100
[[ "$role" != mother ]] || seconds=120
python3 "$dir/gre.py" "$role" --iran-ip "$iran" --foreign-ip "$foreign" \
    --interface "$interface" --seconds "$seconds" >"$dir/gre.txt" 2>&1 &
gre_pid=$!
printf 'Capture starting. Start the other endpoint within 15 seconds.\n'

if [[ "$role" != mother ]]; then
    local_ip=$iran
    peer_ip=$foreign
    if [[ "$role" == foreign ]]; then local_ip=$foreign; peer_ip=$iran; fi

    iperf3 -s -B "$local_ip" -p "$port" >"$dir/iperf-server.txt" 2>&1 &
    server_pid=$!

    python3 -u - "$local_ip" "$peer_ip" >"$dir/ipip.txt" 2>&1 <<'PY' &
import socket
import struct
import sys
import time

src, dst = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_RAW, 4) as sock:
    sock.bind((src, 0))
    for seq in range(45):
        payload = b"IPIP" + struct.pack("!I", seq)
        header = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), seq, 0, 1, 253, 0,
            socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.2"),
        )
        total = sum(struct.unpack("!10H", header))
        while total > 65535:
            total = (total & 65535) + (total >> 16)
        packet = header[:10] + struct.pack("!H", (~total) & 65535) + header[12:] + payload
        sock.sendto(packet, (dst, 0))
        print("IPIP sent", seq, time.time())
        time.sleep(2)
PY
    probe_pid=$!
    sleep 15
    if ! kill -0 "$server_pid" 2>/dev/null; then
        printf 'The local iperf3 listener failed. See %s/iperf-server.txt.\n' "$dir" >&2
    fi
    timeout 16s iperf3 -c "$peer_ip" -B "$local_ip" -p "$port" -t 6 -b 5M >"$dir/tcp.txt" 2>&1 || true
    timeout 16s iperf3 -c "$peer_ip" -B "$local_ip" -p "$port" -t 6 -u -b 1M >"$dir/udp.txt" 2>&1 || true
fi

wait "$gre_pid"
gre_pid=
