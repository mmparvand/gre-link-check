#!/usr/bin/env python3
"""Compare GRE visibility between two Linux hosts and an optional hypervisor."""

import argparse
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path


GRE_PROTOCOL = 47
EXPERIMENTAL_ETHERTYPE = 0x88B5
MAGIC = b"GCHK"
GRE_HEADER = struct.pack("!HH", 0, EXPERIMENTAL_ETHERTYPE)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("iran", "foreign", "mother"))
    parser.add_argument("--iran-ip", type=IPv4Address, required=True)
    parser.add_argument("--foreign-ip", type=IPv4Address, required=True)
    parser.add_argument("--interface", default="any", help="tcpdump interface (default: any)")
    parser.add_argument("--seconds", type=int, help="capture time (default: 75; mother: 120)")
    parser.add_argument("--report", type=Path, help="save the report to a new file at this path")
    args = parser.parse_args()
    if args.seconds is None:
        args.seconds = 120 if args.role == "mother" else 75
    if not 5 <= args.seconds <= 300:
        parser.error("--seconds must be between 5 and 300")
    if args.iran_ip == args.foreign_ip:
        parser.error("the two IPv4 addresses must differ")
    return args


def capture_filter(iran, foreign):
    # Linux supplies a 20-byte outer IPv4 header for the raw socket below.
    header = int.from_bytes(GRE_HEADER, byteorder="big")
    marker = int.from_bytes(MAGIC, byteorder="big")
    return (
        f"ip proto {GRE_PROTOCOL} and host {iran} and host {foreign} "
        f"and ip[0] = 0x45 and ip[20:4] = {header:#010x} and ip[24:4] = {marker:#010x}"
    )


def read_log(stream):
    # pread leaves the shared write offset alone while the child is still running.
    return os.pread(stream.fileno(), os.fstat(stream.fileno()).st_size, 0).decode(
        "utf-8", errors="replace"
    )


def wait_for_capture(process, stream):
    for _ in range(100):
        if process.poll() is not None:
            break
        if "listening on " in read_log(stream):
            return
        time.sleep(0.05)
    raise RuntimeError("tcpdump did not start. " + read_log(stream).strip())


def send_probes(sender, peer, duration):
    stop_at = time.monotonic() + duration
    sequence = 0
    sent = 0
    first_error = None
    run_id = os.urandom(8)
    while time.monotonic() < stop_at:
        sequence += 1
        # The experimental EtherType keeps probes separate from existing IP tunnels.
        payload = GRE_HEADER + MAGIC + run_id + struct.pack("!I", sequence)
        try:
            sender.sendto(payload, (peer, 0))
            sent += 1
        except OSError as error:
            if first_error is None:
                first_error = str(error)
        time.sleep(max(0, min(2, stop_at - time.monotonic())))
    return sent, sequence, first_error


def find_directions(lines, iran, foreign):
    def count(source, destination):
        pattern = rf"(?<![.\d]){re.escape(source)}\s*>\s*{re.escape(destination)}:"
        return len(re.findall(pattern, lines))

    return count(iran, foreign), count(foreign, iran)


def stop_capture(process):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run(args):
    if os.geteuid() != 0:
        raise RuntimeError("run as root or use sudo")
    required = ("tcpdump",) if args.role == "mother" else ("ip", "tcpdump")
    for name in required:
        if not shutil.which(name):
            raise RuntimeError(f"missing {name}; install it and run again")

    iran, foreign = str(args.iran_ip), str(args.foreign_ip)
    local, peer = (foreign, iran) if args.role == "foreign" else (iran, foreign)
    capture_command = [
        "tcpdump", "-nn", "-tt", "-l", "-v", "-i", args.interface,
        capture_filter(iran, foreign),
    ]
    report = [
        f"GRE diagnostic | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"Role: {args.role} | Capture interface: {args.interface} | Window: {args.seconds}s",
        f"Iran: {iran} | Foreign: {foreign}",
    ]

    with tempfile.TemporaryFile() as capture_log, tempfile.TemporaryFile() as ping_log:
        sender = None
        capture = None
        ping = None
        send_result = None
        interrupted = False
        try:
            if args.role != "mother":
                route = subprocess.run(
                    ["ip", "-4", "route", "get", peer, "from", local],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    universal_newlines=True, timeout=4,
                )
                report.append("Public route: " + " ".join(route.stdout.split()))
                sender = socket.socket(socket.AF_INET, socket.SOCK_RAW, GRE_PROTOCOL)
                try:
                    sender.bind((local, 0))
                except OSError as error:
                    raise RuntimeError(f"cannot use source {local}: {error}") from error

            capture = subprocess.Popen(capture_command, stdout=capture_log,
                                       stderr=subprocess.STDOUT,
                                       env={**os.environ, "LC_ALL": "C"})
            wait_for_capture(capture, capture_log)
            print(f"Capture ready on {args.interface}. Window: {args.seconds} seconds.", flush=True)
            if sender is None:
                print("Start the endpoint tests now.", flush=True)
            else:
                print("Start the same script on the other endpoint now.", flush=True)

            if sender is None:
                time.sleep(args.seconds)
            else:
                if shutil.which("ping"):
                    ping = subprocess.Popen(
                        ["ping", "-4", "-n", "-I", local, "-c", "3", "-W", "1", peer],
                        stdout=ping_log, stderr=subprocess.STDOUT,
                        env={**os.environ, "LC_ALL": "C"},
                    )
                send_result = send_probes(sender, peer, args.seconds)
        except KeyboardInterrupt:
            interrupted = True
        finally:
            if capture is not None:
                stop_capture(capture)
            if ping is not None and ping.poll() is None:
                ping.terminate()
                try:
                    ping.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    ping.kill()
                    ping.wait()
            if sender is not None:
                sender.close()

        capture_output = read_log(capture_log)
        iran_to_foreign, foreign_to_iran = find_directions(capture_output, iran, foreign)
        report.append(f"Iran -> Foreign GRE packets seen: {iran_to_foreign}")
        report.append(f"Foreign -> Iran GRE packets seen: {foreign_to_iran}")
        if send_result is not None:
            sent, attempts, error = send_result
            report.append(f"Local GRE send calls succeeded: {sent}/{attempts}")
            if error:
                report.append(f"First GRE send error: {error}")
        if interrupted:
            report.append("Capture ended early (Ctrl+C).")
        if "packets captured" not in capture_output:
            report.append("Capture summary unavailable. Check tcpdump output before interpreting zeros.")
        if args.role == "mother":
            report.append("Passive capture. A packet can be counted on several devices with -i any.")
        else:
            report.extend(("", "Public ICMP ping:", read_log(ping_log).strip() or "Unavailable or interrupted."))
        report.extend(("", "GRE capture and tcpdump counters:", capture_output.strip()))
        return "\n".join(report).strip() + "\n"


def main():
    args = parse_args()
    try:
        report = run(args)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Test could not finish: {error}") from None
    print("\n" + report, end="")
    if args.report:
        try:
            with args.report.open("x", encoding="utf-8") as output:
                output.write(report)
        except OSError as error:
            raise SystemExit(f"Report shown above. Could not save {args.report}: {error}") from None
        print(f"Report saved to {args.report}")


if __name__ == "__main__":
    main()
