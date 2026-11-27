#!/usr/bin/env bash
set -euo pipefail

fail() { printf '%s\n' "$*" >&2; exit 1; }
(( EUID == 0 )) || fail 'Run the command in a root shell.'

read -rp 'Role [iran / foreign / mother]: ' role
case "$role" in iran|foreign|mother) ;; *) fail 'Unknown role.' ;; esac
read -rp 'Iran public IPv4: ' iran
read -rp 'Foreign public IPv4: ' foreign
interface=any
if [[ "$role" == mother ]]; then
    read -rp 'WAN interface [any]: ' interface
    interface=${interface:-any}
fi
port=${GRE_TEST_PORT:-49347}
seconds=${GRE_TEST_SECONDS:-150}
[[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1024 && 10#$port <= 65535 )) ||
    fail 'GRE_TEST_PORT must be between 1024 and 65535.'
[[ "$seconds" =~ ^[0-9]{1,3}$ ]] && (( 10#$seconds >= 30 && 10#$seconds <= 280 )) ||
    fail 'GRE_TEST_SECONDS must be between 30 and 280.'
port=$((10#$port))
seconds=$((10#$seconds))

required=(curl python3 tcpdump)
rpm=(curl python3 tcpdump)
deb=(curl python3 tcpdump)
if [[ "$role" != mother ]]; then
    required+=(ip ping)
    rpm+=(iproute iputils)
    deb+=(iproute2 iputils-ping)
fi
missing=false
for program in "${required[@]}"; do
    command -v "$program" >/dev/null || missing=true
done
if [[ "$missing" == true ]]; then
    if command -v dnf >/dev/null; then
        dnf install -y "${rpm[@]}"
    elif command -v apt-get >/dev/null; then
        apt-get update
        apt-get install -y "${deb[@]}"
    else
        fail "Install these commands first: ${required[*]}"
    fi
fi

python3 - "$iran" "$foreign" <<'PY'
import ipaddress
import sys

try:
    iran, foreign = map(ipaddress.IPv4Address, sys.argv[1:])
    if iran == foreign:
        raise ValueError("Use two different IPv4 addresses.")
except ValueError as error:
    raise SystemExit(str(error))
PY

dir=$(mktemp -d "$PWD/link-check-${role}.XXXXXX")
base=https://raw.githubusercontent.com/mmparvand/gre-link-check/1cf505ca040209d3cae83023d1759ad601eee983
curl --proto '=https' -fsSL --retry 2 --max-time 30 "$base/gre-check.py" -o "$dir/gre.py"
printf '%s  %s\n' 7df34dc63eb58e7bfca994033a45eeef8d50549b62c4623b23a3a29a9dca838f "$dir/gre.py" |
    sha256sum -c --status || fail 'The GRE helper failed its SHA-256 check.'

capture_pid=
gre_pid=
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
    stop "$gre_pid"
    stop "$capture_pid"
    {
        printf 'Role: %s | Iran: %s | Foreign: %s | TCP/UDP port: %s\n' "$role" "$iran" "$foreign" "$port"
        printf 'Report ended: %s\n' "$(date -u +%FT%TZ)"
        for section in gre probes wire; do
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

export LC_ALL=C
filter="ip and host $iran and host $foreign and ((ip proto 4 and ip[40:4] = 0x49504950) or tcp port $port or udp port $port or (icmp and (icmp[0] = 8 or icmp[0] = 0)))"
tcpdump -nn -l -tt -v -i "$interface" "$filter" >"$dir/wire.txt" 2>&1 &
capture_pid=$!
for ((attempt=0; attempt<50; attempt++)); do
    if grep -q 'listening on ' "$dir/wire.txt"; then break; fi
    kill -0 "$capture_pid" 2>/dev/null || fail 'Packet capture could not start. See the report.'
    sleep 0.1
done
grep -q 'listening on ' "$dir/wire.txt" || fail 'Packet capture did not become ready.'

if [[ "$role" == mother ]]; then seconds=$((seconds + 20)); fi
python3 "$dir/gre.py" "$role" --iran-ip "$iran" --foreign-ip "$foreign" \
    --interface "$interface" --seconds "$seconds" >"$dir/gre.txt" 2>&1 &
gre_pid=$!
printf 'Capture ready. Start the other endpoint now. Report folder: %s\n' "$dir"

if [[ "$role" != mother ]]; then
    local_ip=$iran
    peer_ip=$foreign
    if [[ "$role" == foreign ]]; then local_ip=$foreign; peer_ip=$iran; fi
    python3 -u - "$local_ip" "$peer_ip" "$port" "$seconds" >"$dir/probes.txt" 2>&1 <<'PY' &
import collections
import secrets
import socket
import socketserver
import struct
import sys
import threading
import time

local, peer = sys.argv[1:3]
port, seconds = map(int, sys.argv[3:])
token = secrets.token_bytes(8)
format_string = "!4s8sI"
message_size = struct.calcsize(format_string)


def log(event, **fields):
    print("{:.3f} {} {}".format(time.time(), event, " ".join(
        "{}={}".format(key, value) for key, value in fields.items()
    )), flush=True)


def read_message(connection):
    message = bytearray()
    while len(message) < message_size:
        chunk = connection.recv(message_size - len(message))
        if not chunk:
            break
        message.extend(chunk)
    return bytes(message)


class PeerServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def verify_request(self, request, client_address):
        return client_address[0] == peer


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        try:
            message = read_message(self.request)
            if len(message) == message_size and message[:4] == b"LCT1":
                log("TCP peer received", sequence=struct.unpack(format_string, message)[2])
                self.request.sendall(message)
        except OSError as error:
            log("TCP peer error", detail=str(error))


def tcp_probe(sequence):
    message = struct.pack(format_string, b"LCT1", token, sequence)
    start = time.monotonic()
    try:
        with socket.create_connection((peer, port), timeout=1.5, source_address=(local, 0)) as client:
            connected = time.monotonic()
            counts["TCP connected"] += 1
            log("TCP connected", sequence=sequence, connect_ms=round((connected - start) * 1000, 1))
            client.settimeout(1.5)
            client.sendall(message)
            if read_message(client) != message:
                log("TCP reply incomplete", sequence=sequence)
                return
            counts["TCP echoes received"] += 1
            log("TCP echo received", sequence=sequence, total_ms=round((time.monotonic() - start) * 1000, 1))
    except OSError as error:
        log("TCP probe error", sequence=sequence, detail=str(error))


def open_socket(kind, protocol, bind_port, label):
    connection = None
    try:
        connection = socket.socket(socket.AF_INET, kind, protocol)
        connection.bind((local, bind_port))
        connection.setblocking(False)
        log(label + " ready", local=local, port=bind_port)
        return connection
    except OSError as error:
        if connection is not None:
            connection.close()
        log(label + " unavailable", detail=str(error))
        return None


def ipip_packet(sequence):
    payload = b"IPIP" + token + struct.pack("!I", sequence)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), sequence, 0, 1, 253, 0,
        socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.2"),
    )
    total = sum(struct.unpack("!10H", header))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return header[:10] + struct.pack("!H", (~total) & 65535) + header[12:] + payload


tcp_server = None
try:
    tcp_server = PeerServer((local, port), Echo)
    threading.Thread(target=tcp_server.serve_forever, daemon=True).start()
    log("TCP listener ready", local=local, port=port)
except OSError as error:
    log("TCP listener unavailable", detail=str(error))

udp = open_socket(socket.SOCK_DGRAM, 0, port, "UDP listener")
ipip = open_socket(socket.SOCK_RAW, 4, 0, "IP-in-IP sender")
counts = collections.Counter()
sent_at = {}
tcp_worker = None
sequence = 0
start = time.monotonic()
deadline = start + seconds
due = start
try:
    while time.monotonic() < deadline:
        now = time.monotonic()
        if now >= due:
            sequence += 1
            due += 2
            if udp is not None:
                try:
                    udp.sendto(struct.pack(format_string, b"LCU1", token, sequence), (peer, port))
                    counts["UDP sent"] += 1
                    sent_at[sequence] = time.monotonic()
                    log("UDP probe sent", sequence=sequence)
                except OSError as error:
                    log("UDP send error", sequence=sequence, detail=str(error))
            if ipip is not None:
                try:
                    ipip.sendto(ipip_packet(sequence), (peer, 0))
                    counts["IP-in-IP sent"] += 1
                    log("IP-in-IP probe sent", sequence=sequence)
                except OSError as error:
                    log("IP-in-IP send error", sequence=sequence, detail=str(error))
            if tcp_worker is None or not tcp_worker.is_alive():
                counts["TCP attempts"] += 1
                tcp_worker = threading.Thread(target=tcp_probe, args=(sequence,), daemon=True)
                tcp_worker.start()
        if udp is not None:
            for _ in range(32):
                try:
                    message, address = udp.recvfrom(message_size + 1)
                except BlockingIOError:
                    break
                except OSError as error:
                    log("UDP receive error", detail=str(error))
                    break
                if len(message) != message_size or address != (peer, port):
                    continue
                kind, remote_token, remote_sequence = struct.unpack(format_string, message)
                if kind == b"LCU1":
                    counts["UDP peer probes received"] += 1
                    log("UDP peer probe received", sequence=remote_sequence)
                    try:
                        udp.sendto(struct.pack(format_string, b"LCU2", remote_token, remote_sequence), address)
                    except OSError as error:
                        log("UDP echo send error", detail=str(error))
                elif kind == b"LCU2" and remote_token == token:
                    sent = sent_at.pop(remote_sequence, None)
                    if sent is not None:
                        counts["UDP echoes received"] += 1
                        log("UDP echo received", sequence=remote_sequence, rtt_ms=round((time.monotonic() - sent) * 1000, 1))
        time.sleep(0.05)
finally:
    if tcp_worker is not None:
        tcp_worker.join(timeout=3)
    if tcp_server is not None:
        tcp_server.shutdown()
        tcp_server.server_close()
    if udp is not None:
        udp.close()
    if ipip is not None:
        ipip.close()
log("Probe window finished", **dict(counts))
PY
    probe_pid=$!
fi

wait "$gre_pid"
gre_pid=
if [[ -n "$probe_pid" ]]; then
    wait "$probe_pid"
    probe_pid=
fi
