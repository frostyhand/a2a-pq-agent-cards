#!/usr/bin/env bash
# Runs every SDK verifier against the vectors and writes results/*.txt.
# Needs: Node 24+ (ML-DSA in WebCrypto), uv, Go 1.27+ (crypto/mldsa), .NET 10 SDK.
set -euo pipefail
cd "$(dirname "$0")"
[ -d sdks ] || ./fetch-sdks.sh
mkdir -p results
(cd sdks/a2a-js && npx tsx ../../scripts/verify-js.mts) > results/js.txt
sdks/a2a-python/.venv/bin/python scripts/verify_py.py > results/python.txt
(cd go && go run .) > results/go.txt 2>&1
(cd dotnet && dotnet build -c Release -v q -nologo >/dev/null && DOTNET_ROLL_FORWARD=Major dotnet bin/Release/net10.0/pqcards.dll) > results/dotnet.txt
for f in results/*.txt; do printf '%-20s %3s pass %3s fail\n' "$f" "$(grep -c '| PASS' "$f" || true)" "$(grep -c '| FAIL' "$f" || true)"; done
