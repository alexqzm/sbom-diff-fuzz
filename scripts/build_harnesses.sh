#!/usr/bin/env bash
# Собирает обвязки на Go в bin/.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin
(cd harness/cdx-go && go build -o ../../bin/cdx-go .)
echo "bin/cdx-go: $(bin/cdx-go --version)"
