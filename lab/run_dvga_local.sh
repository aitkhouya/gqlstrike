#!/usr/bin/env bash
# Run DVGA without Docker (Python 3.10 environment created with uv).
# The lab listens on 127.0.0.1 only.
set -euo pipefail

LAB_DIR="${LAB_DIR:-$(cd "$(dirname "$0")" && pwd)/.dvga}"
PORT="${PORT:-5013}"
DVGA_REPO="https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application"

command -v uv >/dev/null || { echo "uv is required: https://docs.astral.sh/uv/" >&2; exit 1; }
command -v git >/dev/null || { echo "git is required" >&2; exit 1; }

if [ ! -d "$LAB_DIR/src" ]; then
  mkdir -p "$LAB_DIR"
  git clone --depth 1 "$DVGA_REPO" "$LAB_DIR/src"
fi

cd "$LAB_DIR/src"
if [ ! -x .venv/bin/python ]; then
  uv venv --python 3.10 .venv
  uv pip install --python .venv/bin/python -r requirements.txt
fi

export PATH="$PWD/.venv/bin:$PATH"
export WEB_HOST=127.0.0.1 WEB_PORT="$PORT"
echo "DVGA listening on http://127.0.0.1:$PORT/graphql (Ctrl+C to stop)"
exec python app.py
