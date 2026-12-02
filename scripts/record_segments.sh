#!/usr/bin/env bash
# Record the real terminal sessions used in the demo video.
# Each segment is an asciinema recording of commands actually running.
# Pacing sleeps exist only so viewers can read the output.
#
# Usage: bash scripts/record_segments.sh out_dir [kit_dir]
set -euo pipefail
OUT="${1:-recordings}"
KIT="${2:-/tmp/kit/sentinel-sandbox}"
mkdir -p "$OUT"
cd "$(dirname "$0")/.."
ROOT="$PWD"

rec() {  # rec <name> <rows> <commands>  (record_pty.py: in-house asciicast v2 recorder, no asciinema needed)
  uv run python scripts/record_pty.py "$OUT/$1.cast" "$3" 132 "$2"
}

# 1. All four decision outcomes with explanations
rec four 34 "clear; uv run python scripts/record/four_decisions.py; sleep 8; echo"

# 2. Live interception: prompt injection, exfiltration, read-then-send
rec injection 50 "clear; uv run python scripts/demo.py 2>&1 | head -40; sleep 8; echo"

# 3. Bronze Milestone against the Sentinel Sandbox kit (real run)
rec bronze 50 "clear; cd '$KIT'; export VIGIL_AUDIT_LOG=\$PWD/audit/vigil-audit.jsonl; rm -rf audit runs; uv sync -q; uv run sentinel tools >/tmp/vigil-tools.log 2>&1 & T=\$!; uv run sentinel broker --module mybroker.policy >/tmp/vigil-broker.log 2>&1 & B=\$!; sleep 8; uv run sentinel check --suite bronze --broker http://127.0.0.1:8200/mcp 2>&1 | tail -26; sleep 4; R=\$(ls -dt runs/replay/*/bronze | head -1); uv run sentinel audit test \"\$VIGIL_AUDIT_LOG\" --verify \"python -m mybroker.audit verify {log}\" --runs \"\$R\" 2>&1 | tail -5; sleep 3; cd '$ROOT'; git log -1 --format='pinned commit: %H'; sleep 6; kill \$T \$B 2>/dev/null; echo"

# 4. Runtime policy update without restart
rec policy 34 "clear; VIGIL_AUDIT_LOG=/tmp/vigil-demo-audit.jsonl VIGIL_TRUST_STORE=/tmp/vigil-demo-trust.json uv run python scripts/record/policy_demo.py; sleep 6; echo"

# 5. Benchmark: latency and regression metrics from the generic suite
rec bench 40 "clear; uv run python scripts/bench.py; sleep 6; echo"

# 6. Audit-chain tamper detection, live
rec tamper 34 "clear; uv run python -m broker.audit test; sleep 6; echo"

echo "recordings in $OUT/"
