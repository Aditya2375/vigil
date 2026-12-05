#!/usr/bin/env bash
# Build a PDF from a markdown doc: scripts/build_pdf.sh docs/evaluation.md out.pdf
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp --suffix=.html)
pandoc "$1" -s --self-contained --resource-path="$(dirname "$1"):$PWD" --metadata pagetitle=doc -c docs/build/pdf.css -o "$tmp"
wkhtmltopdf --enable-local-file-access -q --disable-smart-shrinking -s A4 -T 18mm -B 18mm -L 18mm -R 18mm \
  "$tmp" "$2"
