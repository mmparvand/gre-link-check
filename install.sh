#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

if (( $# < 2 )); then
    fail 'Usage: install.sh RAW_GITHUB_COMMIT_URL iran|foreign|mother --iran-ip IP --foreign-ip IP'
fi

source_url=${1%/}
shift
role=$1

if [[ ! "$source_url" =~ ^https://raw\.githubusercontent\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[a-f0-9]{40}$ ]]; then
    fail 'Use a raw.githubusercontent.com source URL pinned to a full Git commit.'
fi

case "$role" in
    iran|foreign|mother) ;;
    *) fail "Invalid role: $role" ;;
esac

(( EUID == 0 )) || fail 'Run the installer as root or pipe it into sudo bash.'
command -v curl >/dev/null || fail 'Install curl first.'
command -v sha256sum >/dev/null || fail 'Install coreutils first.'

work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT
payload=$work_dir/gre-check.py
payload_sha256='7df34dc63eb58e7bfca994033a45eeef8d50549b62c4623b23a3a29a9dca838f'

curl --proto '=https' --tlsv1.2 -fsSL --retry 2 --connect-timeout 15 \
    --max-time 60 "$source_url/gre-check.py" -o "$payload"
printf '%s  %s\n' "$payload_sha256" "$payload" | sha256sum -c --status ||
    fail 'The downloaded script failed its SHA-256 check.'

destination=/usr/local/bin/gre-link-check
if [[ -L "$destination" ]]; then
    fail "Installation path is a symlink: $destination"
fi
if [[ -e "$destination" ]] && ! cmp -s "$payload" "$destination"; then
    fail "A different program is already installed at $destination."
fi

rpm_packages=()
deb_packages=()
add_dependency() {
    if ! command -v "$1" >/dev/null; then
        rpm_packages+=("$2")
        deb_packages+=("$3")
    fi
}

add_dependency python3 python3 python3
add_dependency tcpdump tcpdump tcpdump
if [[ "$role" != mother ]]; then
    add_dependency ip iproute iproute2
    add_dependency ping iputils iputils-ping
fi

if (( ${#rpm_packages[@]} )); then
    if command -v dnf >/dev/null; then
        dnf install -y "${rpm_packages[@]}"
    elif command -v apt-get >/dev/null; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y "${deb_packages[@]}"
    elif command -v yum >/dev/null; then
        yum install -y "${rpm_packages[@]}"
    else
        fail 'Install the missing commands with your distribution package manager, then retry.'
    fi
fi

python3 "$payload" --help >/dev/null
if [[ ! -e "$destination" ]]; then
    install -m 0755 -- "$payload" "$destination"
fi

have_report=false
for arg in "$@"; do
    case "$arg" in
        --report|--report=*) have_report=true ;;
    esac
done
if [[ "$have_report" == false ]]; then
    set -- "$@" --report "gre-$role-$(date -u +%Y%m%dT%H%M%SZ)-$$.txt"
fi

printf 'Installed %s. Starting the %s test.\n' "$destination" "$role"
"$destination" "$@"
