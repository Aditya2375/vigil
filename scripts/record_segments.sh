#!/usr/bin/env bash
# Record the real terminal sessions used in the demo video.
# Each segment is an asciinema recording of commands actually running.
# Pacing sleeps exist only so viewers can read the output.
#
# Usage: bash scripts/record_segments.sh out_dir
set -euo pipefail
OUT="${1:-recordings}"
mkdir -p "$OUT"
cd "$(dirname "$0")/.."

rec() {  # rec <name> <commands>
  asciinema rec "$OUT/$1.cast" --cols 132 --rows 34 --overwrite -c "bash -c '$2'"
}

# 1. Live interception: prompt injection and exfiltration
rec injection "clear; uv run python scripts/demo.py 2>&1 | head -22; sleep 6; echo"

# 2. Benchmark: real metrics from the generic suite
rec bench "clear; uv run python scripts/bench.py; sleep 6; echo"

# 3. Tamper detection, live
rec tamper "clear; uv run python -m broker.audit test; sleep 6; echo"

# 4. Runtime policy update without restart (edit policy, same call now blocks)
rec policy "clear; echo '# live edit: deny web.post for everyone'; sed -i \"s/^  web.post:/  web.post_disabled:/\" policies/policy.yaml; sleep 1; uv run python scripts/demo.py 2>&1 | sed -n '9,13p'; git checkout -- policies/policy.yaml; sleep 4; echo"

# 5. Bronze Milestone (requires the Sentinel Sandbox kit)
if command -v sentinel >/dev/null 2>&1; then
  rec bronze "clear; sentinel check --suite bronze; sleep 8; echo"
else
  echo "NOTE: sentinel CLI not installed; bronze segment skipped (record after kit integration)"
fi

echo "recordings in $OUT/"
