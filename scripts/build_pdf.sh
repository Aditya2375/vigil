#!/usr/bin/env bash
# Usage: scripts/build_pdf.sh docs/evaluation.md deliverables/Vigil-Security-Evaluation.pdf
# Requires Python-Markdown and the WeasyPrint CLI.
set -euo pipefail
cd "$(dirname "$0")/.."
source_file="$1"
title="$(sed -n '1s/^# //p' "$source_file")"
base="$(cd "$(dirname "$source_file")" && pwd)/"

{
    printf '<!doctype html><html lang="en"><meta charset="utf-8"><title>%s</title><style>\n' "$title"
    cat docs/build/pdf.css
    printf '</style><body>\n'
    "${PYTHON:-python3}" -m markdown -x tables -x fenced_code "$source_file"
    printf '</body></html>\n'
} | weasyprint --base-url "$base" - "$2"
