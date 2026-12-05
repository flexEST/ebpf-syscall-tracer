#!/bin/bash
# End-to-end smoke test: needs root, a BPF-capable kernel and tracefs.
# Usage: sudo tests/smoke.sh [path/to/ebpf-syscall-tracer]
set -u
BIN=${1:-build/ebpf-syscall-tracer}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fail=0

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
if [ ! -d /sys/kernel/tracing/events ] && [ ! -d /sys/kernel/debug/tracing/events ]; then
	mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
fi

"$BIN" --json -t exec,file,net --learn 0 -d 5 \
	-F "$TMP/fg.svg" --folded "$TMP/fg.folded" --alerts "$TMP/alerts.jsonl" \
	> "$TMP/out.jsonl" 2> "$TMP/err.txt" &
TR=$!
sleep 1.5

cp /bin/true "$TMP/payload"
"$TMP/payload"                      # exec from a writable dir
cat /etc/hostname > /dev/null       # file open
cat /etc/shadow > /dev/null 2>&1    # sensitive file
python3 - <<'PY'                    # bind + accept + connect
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
c = socket.socket(); c.connect(s.getsockname()); a, _ = s.accept()
PY
wait $TR

check() { # description, pattern, file
	if grep -q -- "$2" "$3"; then echo "ok   - $1"; else echo "FAIL - $1"; fail=1; fi
}
check "execve captured"            '"syscall":"execve".*payload'        "$TMP/out.jsonl"
check "openat captured"            '"syscall":"open".*/etc/hostname'    "$TMP/out.jsonl"
check "bind captured"              '"syscall":"bind".*"addr":"127.0.0.1"' "$TMP/out.jsonl"
check "connect captured"           '"syscall":"connect".*"addr":"127.0.0.1"' "$TMP/out.jsonl"
check "accept captured"            '"syscall":"accept"'                 "$TMP/out.jsonl"
check "alert: exec_from_tmp"       '"kind":"exec_from_tmp"'             "$TMP/alerts.jsonl"
check "alert: credential access"   '"kind":"credential_file_access"'    "$TMP/alerts.jsonl"
check "folded stacks written"      ';open;'                             "$TMP/fg.folded"
check "svg written"                '</svg>'                             "$TMP/fg.svg"
exit $fail
