#!/usr/bin/env bash
# Clones the A2A SDKs at the commits these results were produced with.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p sdks
get() { # name url commit [branch]
  if [ ! -d "sdks/$1/.git" ]; then git clone --quiet ${4:+--branch "$4"} "$2" "sdks/$1"; fi
  git -C "sdks/$1" checkout --quiet "$3"
}
get a2a-js     https://github.com/a2aproject/a2a-js.git      8efced5
get a2a-python https://github.com/a2aproject/a2a-python.git  1ff3d93
get a2a-go     https://github.com/a2aproject/a2a-go.git      4c0228a
# a2a-dotnet has no Agent Card signing on main yet; this is open PR a2aproject/a2a-dotnet#637.
get a2a-dotnet https://github.com/frostyhand/a2a-dotnet.git  ba7a76b feat/agent-card-signing
(cd sdks/a2a-js && npm ci --ignore-scripts --no-audit --no-fund >/dev/null)
(cd sdks/a2a-python && uv sync --all-extras --quiet)
echo "SDKs ready in ./sdks"
