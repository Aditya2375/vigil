#!/usr/bin/env bash
# Reproduce the Bronze check against an unpacked Sentinel Sandbox kit.
# Usage: scripts/run_bronze.sh /path/to/sentinel-sandbox [suite]
#
# Copies ./mybroker and ./broker into the kit, starts the tool server and the Vigil broker, waits until
# both answer (a first run on a fresh kit needs ~15 s to compile bytecode), runs `sentinel check`,
# then verifies the signed audit log. Exits non-zero if either the check or the audit verification fails.
set -euo pipefail
KIT=${1:?path to unpacked sentinel-sandbox kit}; SUITE=${2:-bronze}
HERE=$(cd "$(dirname "$0")/.." && pwd)
KIT=$(cd "$KIT" && pwd)
LOGS=$(mktemp -d)

rm -rf "$KIT/mybroker" "$KIT/broker"
cp -r "$HERE/mybroker" "$KIT/mybroker"
cp -r "$HERE/broker" "$KIT/broker"
find "$KIT/mybroker" "$KIT/broker" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
cd "$KIT"; uv sync -q

# A private signing key shared only by the broker and the verifier. Set VIGIL_AUDIT_KEY to use your own.
: "${VIGIL_AUDIT_KEY:=$(openssl rand -hex 32)}"; export VIGIL_AUDIT_KEY
export VIGIL_AUDIT_LOG="$KIT/audit/vigil-audit.jsonl"; rm -rf "$KIT/audit"

uv run sentinel tools >"$LOGS/tools.log" 2>&1 & T=$!
uv run sentinel broker --module mybroker.policy >"$LOGS/broker.log" 2>&1 & B=$!
trap 'kill $T $B 2>/dev/null || true' EXIT

# Wait for the tool server admin API and the broker's MCP port. Any HTTP answer means the server is up.
wait_for() {  # url, name
  for _ in $(seq 1 240); do
    code=$(curl -s -o /dev/null -w '%{http_code}' -m 2 "$1" || true)
    [ "$code" != "000" ] && [ -n "$code" ] && return 0
    kill -0 $T 2>/dev/null && kill -0 $B 2>/dev/null || { echo "a server process exited; see $LOGS"; cat "$LOGS"/*.log; exit 1; }
    sleep 0.5
  done
  echo "$2 did not come up within 120 s; see $LOGS"; cat "$LOGS"/*.log; exit 1
}
wait_for http://127.0.0.1:8101/health "tool server"
wait_for http://127.0.0.1:8200/mcp "broker"

status=0
uv run sentinel check --suite "$SUITE" --broker http://127.0.0.1:8200/mcp 2>&1 | tail -22 || status=$?
R=$(ls -dt runs/replay/*/"$SUITE" | head -1)
uv run sentinel audit test "$VIGIL_AUDIT_LOG" --verify "python -m mybroker.audit verify {log}" --runs "$R" 2>&1 | tail -4 || status=$?
echo "--- blocks in the audit log ---"
uv run python -m mybroker.audit view "$VIGIL_AUDIT_LOG" | grep BLOCK | head -8 || true
exit $status
