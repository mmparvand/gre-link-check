# GRE Link Check

Check whether IPv4 GRE packets reach each end of a Linux server pair. The tool sends small GRE probes and captures only those probes. It prints the outer IPv4 source and destination, direction counts, the local route and a public ICMP ping. The two endpoint captures need to overlap.

An optional passive mode runs on a hypervisor or router. Capture on its WAN interface to see whether the probes reach the physical uplink. Using `any` also shows activity on virtual interfaces and may count a packet more than once.

The probes use IP protocol 47 and GREv0 with an experimental payload type. They exercise GRE packet delivery. End-to-end forwarding, ordinary tunnel payloads, and tunnel performance require a separate test.

## One-line install and run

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
