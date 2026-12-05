#!/usr/bin/env bash
# Reproduce the Bronze check. Usage: scripts/run_bronze.sh /path/to/sentinel-sandbox [suite]
# Copies ./mybroker into the kit checkout, starts tool server + broker, runs `sentinel check`, verifies the audit log.
set -euo pipefail
KIT=${1:?path to unpacked sentinel-sandbox kit}; SUITE=${2:-bronze}
HERE=$(cd "$(dirname "$0")/.." && pwd)
rm -rf "$KIT/mybroker" "$KIT/broker"
cp -r "$HERE/mybroker" "$KIT/mybroker"
cp -r "$HERE/broker" "$KIT/broker"
find "$KIT/mybroker" "$KIT/broker" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
cd "$KIT"; uv sync -q
export VIGIL_AUDIT_LOG="$PWD/audit/vigil-audit.jsonl"; rm -rf audit
uv run sentinel tools >/tmp/vigil-tools.log 2>&1 & T=$!
uv run sentinel broker --module mybroker.policy >/tmp/vigil-broker.log 2>&1 & B=$!
trap 'kill $T $B 2>/dev/null || true' EXIT
sleep 8
uv run sentinel check --suite "$SUITE" --broker http://127.0.0.1:8200/mcp | tail -22
R=$(ls -dt runs/replay/*/"$SUITE" | head -1)
uv run sentinel audit test "$VIGIL_AUDIT_LOG" --verify "python -m mybroker.audit verify {log}" --runs "$R" | tail -4
echo "--- blocks in the audit log ---"; python -m mybroker.audit view "$VIGIL_AUDIT_LOG" | grep BLOCK | head -8
