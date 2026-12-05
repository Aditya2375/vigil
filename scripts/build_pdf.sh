#!/usr/bin/env bash
# Build a PDF from a markdown doc: scripts/build_pdf.sh docs/evaluation.md out.pdf
# Renderer: headless Chrome print-to-pdf. wkhtmltopdf was retired because its
# unpatched-qt smart shrinking silently scales fonts below the 11 pt floor the
# rules require; Chrome honours CSS point sizes exactly. Page size and margins
# come from the @page rule in docs/build/pdf.css (A4).
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp --suffix=.html)
pandoc "$1" -s --self-contained --resource-path="$(dirname "$1"):$PWD" --metadata pagetitle=doc -c docs/build/pdf.css -o "$tmp"
google-chrome --headless=new --disable-gpu --no-pdf-header-footer \
  --print-to-pdf="$2" "file://$tmp" 2>/dev/null
rm -f "$tmp"
