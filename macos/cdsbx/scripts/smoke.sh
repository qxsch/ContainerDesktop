#!/usr/bin/env bash
# Real-VM smoke test of the macOS cdsbx build: run, mounts, warm pool and every network mode.
# Needs network access for the networked cases. Usage: macos/cdsbx/scripts/smoke.sh [path/to/cdsbx]
set -uo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
cdsbx="${1:-$root/target/cdsbx-macos/release/cdsbx}"
export CDSBX_HOME="${CDSBX_HOME:-$(mktemp -d /tmp/cdsbx-smoke.XXXXXX)}"
work="$(mktemp -d /tmp/cdsbx-smoke-work.XXXXXX)"
trap 'rm -rf "$work"' EXIT
failures=0

check() {
    local name="$1" expected="$2"
    shift 2
    local out
    out="$("$@" 2>&1)"
    if grep -q -- "$expected" <<<"$out"; then
        echo "ok    $name"
    else
        echo "FAIL  $name (expected: $expected)"
        sed 's/^/      /' <<<"$out" | tail -8
        failures=$((failures + 1))
    fi
}

# Runs a command in a sandbox under a policy file, approving its plan hash.
policy_run() {
    local file="$1" profile="$2" script="$3" hash
    hash="$("$cdsbx" network explain "$file" 2>&1 | grep -oE 'SHA256: [0-9a-f]{64}' | tail -1 | cut -d' ' -f2)"
    "$cdsbx" run --profile "$profile" --firewall "$file" --approve "$hash" -- /bin/sh -c "$script"
}

check "run" "hello-vz" "$cdsbx" run -- /bin/echo hello-vz
check "exit status" "status=7" sh -c "'$cdsbx' run -- /bin/sh -c 'exit 7'; echo status=\$?"

mkdir -p "$work/ro" "$work/rw" && echo data >"$work/ro/in.txt"
check "read-only mount" "Read-only" "$cdsbx" run --mount "$work/ro,/mnt/ro,ro" -- /bin/sh -c 'cat /mnt/ro/in.txt; touch /mnt/ro/x'
"$cdsbx" run --mount "$work/rw,/mnt/rw,rw" -- /bin/sh -c 'echo out >/mnt/rw/out.txt' >/dev/null 2>&1
check "writable mount" "out" cat "$work/rw/out.txt"

head -c 100000 /dev/urandom >"$work/up.bin"
"$cdsbx" create files --profile base >/dev/null 2>&1 && "$cdsbx" start files >/dev/null 2>&1
"$cdsbx" upload files "$work/up.bin" /tmp/ >/dev/null 2>&1 && "$cdsbx" download files /tmp/up.bin "$work/down.bin" >/dev/null 2>&1
check "upload and download" "same" sh -c "cmp '$work/up.bin' '$work/down.bin' && echo same"
"$cdsbx" stop files >/dev/null 2>&1
"$cdsbx" rm --yes files >/dev/null 2>&1

"$cdsbx" prepare >/dev/null 2>&1
"$cdsbx" pool serve >/dev/null 2>&1 &
pool=$!
sleep 3
check "warm pool" '"launch":"pool"' "$cdsbx" bench --launch pool --runs 3 --json
kill "$pool" 2>/dev/null
wait "$pool" 2>/dev/null

check "network none" "blocked" "$cdsbx" run --network none -- /bin/sh -c 'wget -T3 -qO- http://example.com >/dev/null 2>&1 && echo open || echo blocked'
check "allowlist allows" "allowed=200" "$cdsbx" run --profile dev --network allowlist --domain example.com -- \
    /bin/sh -c 'curl -sS -m10 -o /dev/null -w "allowed=%{http_code}" https://example.com'
check "allowlist denies" "denied=000" "$cdsbx" run --profile dev --network allowlist --domain example.com -- \
    /bin/sh -c 'curl -sS -m10 -o /dev/null -w "denied=%{http_code}" https://github.com'
check "denylist" "example=200 github=000" "$cdsbx" run --profile dev --network denylist --domain github.com -- \
    /bin/sh -c 'a=$(curl -sS -m10 -o /dev/null -w %{http_code} https://example.com); b=$(curl -sS -m10 -o /dev/null -w %{http_code} https://github.com); echo "example=$a github=$b"'

cat >"$work/firewall.yaml" <<'EOF'
version: 1
network:
  mode: firewall
  default: deny
  dns: true
  rules:
    - {name: web, action: allow, protocol: tcp, ports: [443]}
    - {name: time, action: allow, protocol: udp, destinations: [162.159.200.1], ports: [123]}
    - {name: no-range, action: deny, destinations: [1.0.0.0/24]}
EOF
check "firewall" "https=200 http=denied range=denied ntp=ok" policy_run "$work/firewall.yaml" dev '
a=$(curl -sS -m10 -o /dev/null -w %{http_code} https://example.com)
curl -sS -m5 -o /dev/null http://example.com 2>/dev/null && b=open || b=denied
curl -sS -m5 -k -o /dev/null https://1.0.0.1 2>/dev/null && c=open || c=denied
ntpd -n -q -p 162.159.200.1 >/dev/null 2>&1 && d=ok || d=fail
echo "https=$a http=$b range=$c ntp=$d"'

cat >"$work/hybrid.yaml" <<'EOF'
version: 1
network:
  mode: hybrid
  default: deny
  dns: policy
  transparent: true
  rules:
    - {action: allow, protocol: https, domains: [github.com]}
EOF
check "hybrid broker and transparent TCP" "proxy=200 transparent=200 other=000" policy_run "$work/hybrid.yaml" dev '
a=$(curl -sS -m10 -o /dev/null -w %{http_code} https://github.com)
b=$(env -u HTTPS_PROXY -u https_proxy curl -sS -m10 -o /dev/null -w %{http_code} https://github.com)
c=$(curl -sS -m10 -o /dev/null -w %{http_code} https://example.com 2>/dev/null)
echo "proxy=$a transparent=$b other=$c"'

if [ "$failures" -eq 0 ]; then echo "all smoke tests passed"; else echo "$failures smoke test(s) failed"; fi
exit "$failures"
