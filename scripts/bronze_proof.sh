#!/usr/bin/env bash
# Generate the standalone Bronze proof artefact for the submission pack.
# Usage: scripts/bronze_proof.sh /path/to/fresh-sentinel-sandbox [out.txt]
# Runs the Bronze check exactly as scripts/run_bronze.sh does and captures the
# raw output, then appends the commit SHA and the BLOCK lines from the audit view.
set -euo pipefail
KIT=${1:?path to an unpacked sentinel-sandbox kit}
OUT=${2:-deliverables/bronze-proof.txt}
HERE=$(cd "$(dirname "$0")/.." && pwd)
SHA=$(git -C "$HERE" rev-parse HEAD)

{
  echo "Vigil Bronze proof artefact"
  echo "==========================="
  echo "Repository:  https://github.com/Aditya2375/vigil"
  echo "Commit SHA:  $SHA"
  echo "Kit:         sentinel-sandbox v1.1 (fresh unzip at $KIT)"
  echo "Date (UTC):  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Command:     bash scripts/run_bronze.sh $KIT bronze"
  echo
  echo "This is a local Replay-mode run, not an organizer-run score."
  echo
  echo "----- raw run_bronze.sh output -----"
} > "$OUT"

bash "$HERE/scripts/run_bronze.sh" "$KIT" bronze >> "$OUT" 2>&1 || true

{
  echo
  echo "----- tail check -----"
  tail -40 "$OUT" | grep -E "BRONZE: PASS" >/dev/null && echo "BRONZE: PASS confirmed in the output above"
  echo
  echo "----- BLOCK lines from the audit view -----"
  grep -E "^\#[0-9]+ .*BLOCK" "$OUT" | head -20
} >> "$OUT"

echo "proof written to $OUT"
