# GRE Link Check

Check whether IPv4 GRE packets reach each end of a Linux server pair. The tool sends small GRE probes and captures only those probes. It prints the outer IPv4 source and destination, direction counts, the local route and a public ICMP ping. The two endpoint captures need to overlap.

An optional passive mode runs on a hypervisor or router. Capture on its WAN interface to see whether the probes reach the physical uplink. Using `any` also shows activity on virtual interfaces and may count a packet more than once.

The probes use IP protocol 47 and GREv0 with an experimental payload type. They exercise GRE packet delivery. End-to-end forwarding, ordinary tunnel payloads, and tunnel performance require a separate test.

## Run the complete diagnostic

Run the same command in a root Bash shell on both endpoints. Select `iran` on
one and `foreign` on the other, then enter the same two public IPv4 addresses.
The optional `mother` role captures passively on a hypervisor or router. Start
it before the two endpoints when using it.

```bash
(tmp=$(mktemp) && trap 'rm -f -- "$tmp"' EXIT && curl -fsSL https://raw.githubusercontent.com/mmparvand/gre-link-check/main/gre-link-check-all.sh -o "$tmp" && bash "$tmp")
```

The script installs missing dependencies on Debian/Ubuntu and AlmaLinux/RHEL.
It records GRE, IP-in-IP, ICMP, TCP connection and echo results, and independent
UDP sequence and echo results in one text report. TCP and UDP use port 49347.
To choose a different free port for both endpoints, set `GRE_TEST_PORT` before
running. The default capture runs for 150 seconds. Set `GRE_TEST_SECONDS` to
choose 30–280 seconds. Capture on the parent WAN interface to trace that segment.
Probes are small connectivity checks. Use a separate benchmark for peak capacity.

## Install the original GRE-only tool

From a root Bash shell on AlmaLinux, RHEL, Ubuntu, or Debian, replace the two documentation IP addresses in the command with your own server addresses. `curl` must already be available. The installer installs missing dependencies, verifies the downloaded Python file against its pinned SHA-256, and saves an automatically named text report in the current directory.

On the Iran endpoint:

```bash
(set -o pipefail; base=https://raw.githubusercontent.com/mmparvand/gre-link-check/1cf505ca040209d3cae83023d1759ad601eee983; curl -fsSL "$base/install.sh" | bash -s -- "$base" iran --iran-ip 192.0.2.10 --foreign-ip 198.51.100.20)
```

On the foreign endpoint, use the same command with `foreign` in place of `iran`. On the parent host, use `mother --interface WAN_INTERFACE` in place of `iran`. Start the parent capture first and the endpoint tests within a few seconds of one another.

Run again after installation:

```bash
sudo gre-link-check iran --iran-ip 192.0.2.10 --foreign-ip 198.51.100.20 --report gre-iran.txt
```

The endpoint IP arguments are the public IPv4 addresses configured on the endpoint hosts. Run `gre-link-check --help` for the remaining options.
