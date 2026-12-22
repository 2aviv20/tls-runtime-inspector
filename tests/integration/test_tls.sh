#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/../.."

MODE="${1:-single}"

case "$MODE" in
    single)
        CLIENT_SOURCE="tests/tls/client.c"
        CLIENT_BINARY="build/client"
        EXPECTED_THREADS=1
        ;;
    multi)
        CLIENT_SOURCE="tests/tls/multi_client.c"
        CLIENT_BINARY="build/multi_client"
        EXPECTED_THREADS=4
        ;;
    *)
        echo "Usage: $0 [single|multi]"
        exit 1
        ;;
esac

echo "Test mode: $MODE"

TMP_DIR=$(mktemp -d)

SERVER_PID=""
CLIENT_PID=""
INSPECTOR_PID=""

cleanup() {
    for pid in "$INSPECTOR_PID" "$CLIENT_PID" "$SERVER_PID"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done

    rm -rf "$TMP_DIR"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
    echo "[FAIL] $1"

    for file in "$TMP_DIR"/*.log; do
        if [[ -f "$file" ]]; then
            echo "--- $file ---"
            cat "$file"
        fi
    done

    exit 1
}

wait_for_log() {
    local file="$1"
    local pattern="$2"
    local pid="$3"

    for ((i = 0; i < 100; i++)); do
        if grep -qF "$pattern" "$file" 2>/dev/null; then
            return 0
        fi

        if ! kill -0 "$pid" 2>/dev/null; then
            fail "Process $pid exited unexpectedly"
        fi

        sleep 0.1
    done

    fail "Timeout waiting for: $pattern"
}

echo "[1/7] Building BPF"

clang -O2 -g -target bpf \
    -D__TARGET_ARCH_x86 \
    -I/usr/include/x86_64-linux-gnu \
    -c bpf/tls.bpf.c \
    -o bpf/tls.bpf.o

echo "[2/7] Building Inspector, client and server"

go build \
    -o "$TMP_DIR/inspector" \
    ./cmd/inspector

# The Inspector captures payload only from the test executables in build/.

mkdir -p build

gcc -O0 -g -Wall -Wextra \
    "$CLIENT_SOURCE" \
    -o "$CLIENT_BINARY" \
    -lssl -lcrypto -pthread

gcc -O0 -g -Wall -Wextra \
    tests/tls/server.c \
    -o "$TMP_DIR/server" \
    -lssl -lcrypto

echo "[3/7] Starting TLS server"

# The server exits after one connection per client thread.

"$TMP_DIR/server" "$EXPECTED_THREADS" \
    > "$TMP_DIR/server.log" 2>&1 &

SERVER_PID=$!

wait_for_log \
    "$TMP_DIR/server.log" \
    "listening on" \
    "$SERVER_PID"

echo "[4/7] Starting TLS client"

mkfifo "$TMP_DIR/client.stdin"

exec 3<>"$TMP_DIR/client.stdin"

"$CLIENT_BINARY" \
    < "$TMP_DIR/client.stdin" \
    > "$TMP_DIR/client.log" 2>&1 &

CLIENT_PID=$!

wait_for_log \
    "$TMP_DIR/client.log" \
    "Press ENTER" \
    "$CLIENT_PID"

echo "[5/7] Attaching Inspector to PID $CLIENT_PID"

"$TMP_DIR/inspector" \
    -pid "$CLIENT_PID" \
    > "$TMP_DIR/inspector.log" 2>&1 &

INSPECTOR_PID=$!

wait_for_log \
    "$TMP_DIR/inspector.log" \
    "All four probes attached." \
    "$INSPECTOR_PID"

echo "[6/7] Releasing TLS client"

printf '\n' >&3

# Both clients exit with status 0 only after a complete exchange,
# so wait up to 30 seconds for the process itself.

for ((i = 0; i < 300; i++)); do
    if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
        break
    fi

    sleep 0.1
done

if kill -0 "$CLIENT_PID" 2>/dev/null; then
    fail "TLS client timeout"
fi

wait "$CLIENT_PID" || fail "TLS client failed"
CLIENT_PID=""

# Status 0 means that every connection ended with close_notify on both sides.

wait "$SERVER_PID" || fail "TLS server failed"
SERVER_PID=""

TARGET_PID=$(sed -nE \
    's/^PID: ([0-9]+)$/\1/p' \
    "$TMP_DIR/client.log" | head -n 1)

# Normalize the client log to
# "TID OPERATION REQUESTED RESULT CAPTURED_SIZE DATA".
# The payload columns are the fixed messages from tests/tls. They fit in one
# event, so a successful call must capture exactly RESULT bytes.
# The single-threaded client does not print a TID: it equals its PID.
# A stable sort by TID keeps the event order within each thread and
# ignores the order in which different threads were scheduled.

if [[ "$MODE" == "single" ]]; then
    sed -nE \
        -e "s/^SSL_write: requested=([0-9]+) result=([1-9][0-9]*)$/$TARGET_PID WRITE \1 \2 \2 Hello from TLS client/p" \
        -e "s/^SSL_read: requested=([0-9]+) result=([1-9][0-9]*)$/$TARGET_PID READ \1 \2 \2 Hello from TLS server/p" \
        -e "s/^SSL_read: requested=([0-9]+) result=(0|-[0-9]+)$/$TARGET_PID READ \1 \2 0 /p" \
        "$TMP_DIR/client.log"
else
    sed -nE \
        -e 's/^Worker=([0-9]+) TID=([0-9]+) OP=WRITE Requested=([0-9]+) Result=([1-9][0-9]*)$/\2 WRITE \3 \4 \4 Hello from TLS worker \1/p' \
        -e 's/^Worker=[0-9]+ TID=([0-9]+) OP=READ Requested=([0-9]+) Result=([1-9][0-9]*)$/\1 READ \2 \3 \3 Hello from TLS server/p' \
        -e 's/^Worker=[0-9]+ TID=([0-9]+) OP=READ Requested=([0-9]+) Result=(0|-[0-9]+)$/\1 READ \2 \3 0 /p' \
        "$TMP_DIR/client.log"
fi | sort -s -n -k1,1 > "$TMP_DIR/expected.txt"

# Wait until the number of captured events
# matches the number reported by the client.

EXPECTED_CALLS=$(wc -l < "$TMP_DIR/expected.txt")

for ((i = 0; i < 100; i++)); do
    CAPTURED_CALLS=$(grep -c '^PID=' \
        "$TMP_DIR/inspector.log" || true)

    if [[ "$CAPTURED_CALLS" -ge "$EXPECTED_CALLS" ]]; then
        break
    fi

    sleep 0.1
done

kill -INT "$INSPECTOR_PID"

wait "$INSPECTOR_PID" || fail "Inspector failed"
INSPECTOR_PID=""

exec 3>&-

echo "[7/7] Comparing results"

sed -nE \
    's/.* NS_TID=([0-9]+) OP=(READ|WRITE) Requested=([0-9-]+) Result=([0-9-]+) Duration=[1-9][0-9]*ns CapturedSize=([0-9]+), Data=(.*)$/\1 \2 \3 \4 \5 \6/p' \
    "$TMP_DIR/inspector.log" \
    | sort -s -n -k1,1 \
    > "$TMP_DIR/actual.txt"

if ! diff -u \
    "$TMP_DIR/expected.txt" \
    "$TMP_DIR/actual.txt"; then

    fail "Captured events do not match client events"
fi

if ! grep -q '^PID=' "$TMP_DIR/inspector.log"; then
    fail "No events captured"
fi

CAPTURED_THREADS=$(cut -d ' ' -f 1 "$TMP_DIR/actual.txt" | sort -u | wc -l)

if [[ "$CAPTURED_THREADS" -ne "$EXPECTED_THREADS" ]]; then
    fail "Expected $EXPECTED_THREADS threads, captured $CAPTURED_THREADS"
fi

if grep '^PID=' "$TMP_DIR/inspector.log" \
    | grep -qv "NS_PID=$TARGET_PID "; then

    fail "Unexpected namespace PID"
fi

echo
cat "$TMP_DIR/inspector.log"

echo
echo "[PASS] TLS Integration Test"
echo "Validated $EXPECTED_CALLS TLS operations across $CAPTURED_THREADS thread(s)"