#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
    echo 'Run the ExitFlow installer with sudo or as root.' >&2
    exit 1
fi

release="${1:-latest}"
if (( $# )); then shift; fi
repo=https://github.com/LordDeveloper/exitflow/releases
if [[ "$release" == latest ]]; then
    base="$repo/latest/download"
elif [[ "$release" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    base="$repo/download/$release"
else
    echo 'Specify latest or a release tag such as v1.2.38.' >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo 'Unsupported CPU architecture.' >&2; exit 1 ;;
esac
asset="exitflow-agent-linux-$arch"
temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT
echo "Downloading ExitFlow Agent ($arch, $release)..."
curl -fsSL --retry 3 "$base/$asset" -o "$temp/$asset"
curl -fsSL --retry 3 "$base/exitflow-agent-SHA256SUMS" -o "$temp/sums"
echo 'Verifying ExitFlow Agent download...'
(
    cd "$temp"
    awk -v asset="$asset" '$2 == asset { print }' sums | nice -n 10 sha256sum --strict --check -
)
chmod 755 "$temp/$asset"
if [[ "${1:-}" == --upgrade ]]; then
    if (( $# != 1 )); then
        echo 'Usage: install-exitflow-agent.sh [latest|TAG] --upgrade' >&2
        exit 1
    fi
    echo 'Updating the installed ExitFlow Agent...'
    nice -n 10 "$temp/$asset" upgrade-installed </dev/null
    exit
fi
echo 'Starting ExitFlow Agent installer...'
nice -n 10 "$temp/$asset" install "$@" </dev/null
