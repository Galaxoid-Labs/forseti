#!/usr/bin/env bash
# End-to-end smoke test of a built node: start it on regtest, mine three
# blocks over RPC, restart it, check the chain survived, stop it cleanly.
# Used by the release workflow on every platform (Git Bash on Windows).
#
#   contrib/smoke-test.sh ./forseti [scratch-dir]
set -euo pipefail

BIN="${1:?usage: smoke-test.sh <forseti binary> [scratch-dir]}"
DIR="${2:-$(mktemp -d)}"
PORT=18999
URL="http://127.0.0.1:$PORT/"
LOG="$DIR/smoke.log"
mkdir -p "$DIR"

rpc() {
    curl -s --max-time 30 --user smoke:smoke -H 'content-type: application/json' \
        --data-binary "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"$1\",\"params\":[${2:-}]}" "$URL"
}

start_node() {
    "$BIN" --network=regtest --no-p2p --datadir="$DIR/data" --rpcport=$PORT \
        --rpcuser=smoke --rpcpassword=smoke >>"$LOG" 2>&1 </dev/null &
    NODE_PID=$!
    for _ in $(seq 1 60); do
        if rpc getblockcount 2>/dev/null | grep -q '"result":[0-9]'; then
            return 0
        fi
        if ! kill -0 "$NODE_PID" 2>/dev/null; then
            break
        fi
        sleep 1
    done
    echo "node did not come up; log follows" >&2
    cat "$LOG" >&2
    exit 1
}

stop_node() {
    rpc stop >/dev/null
    if ! wait "$NODE_PID"; then
        echo "node exited with an error; log follows" >&2
        cat "$LOG" >&2
        exit 1
    fi
}

expect() { # <what> <output> <pattern>
    if ! grep -q "$3" <<<"$2"; then
        echo "FAIL: $1: $2" >&2
        cat "$LOG" >&2
        kill "$NODE_PID" 2>/dev/null || true
        exit 1
    fi
    echo "ok: $1"
}

"$BIN" --help >/dev/null 2>&1 || { echo "FAIL: --help" >&2; exit 1; }
echo "ok: --help"

start_node
expect "fresh node is at genesis" "$(rpc getblockcount)" '"result":0'
expect "mine 3 blocks" \
    "$(rpc generatetoaddress '3,"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"')" '"result":\["'
expect "tip is 3" "$(rpc getblockcount)" '"result":3'
expect "UTXO set has 3 coins" "$(rpc gettxoutsetinfo)" '"txouts":3'
stop_node
echo "ok: clean stop"

start_node
expect "chain survived a restart" "$(rpc getblockcount)" '"result":3'
stop_node
echo "smoke OK"
