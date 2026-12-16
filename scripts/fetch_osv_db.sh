#!/usr/bin/env bash
# Скачивает локальные базы OSV для экосистем затравочного корпуса.
# OSV-Scanner загружает базу только для экосистем, встреченных во входе, поэтому
# подаём ему зонд p01_baseline (PyPI, npm, Maven, Go, crates.io).
# Базы ложатся в кэш OSV-Scanner (~/.cache/osv-scalibr); дата загрузки пишется в
# runs/osv-db.txt, чтобы её можно было указать в отчёте.
set -euo pipefail
cd "$(dirname "$0")/.."
OSV=${SBOMDIFF_OSV_SCANNER:-$(command -v osv-scanner || echo "$HOME/go/bin/osv-scanner")}
tmp=$(mktemp -d)
cp corpus/seeds/probes/p01_baseline.cdx.json "$tmp/bom.cdx.json"
"$OSV" scan source -L "$tmp/bom.cdx.json" --offline-vulnerabilities \
  --download-offline-databases -f json >/dev/null 2>"$tmp/err" || true
grep -i -E "loaded|could not" "$tmp/err" || true
mkdir -p runs
{ echo "downloaded: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; "$OSV" --version | head -1; } > runs/osv-db.txt
rm -rf "$tmp"
