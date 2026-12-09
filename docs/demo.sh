#!/usr/bin/env bash
# Scripted terminal demo: runs real gqlstrike commands against local labs only.
# Needs: DVGA on 127.0.0.1:5013 (make lab or make lab-local) and the venv active.
set -u

type_cmd() {
  printf '\033[1;32m$\033[0m '
  local s="$1" i
  for ((i = 0; i < ${#s}; i++)); do printf '%s' "${s:i:1}"; sleep 0.02; done
  printf '\n'
  sleep 0.4
}

clear
echo "# GQLStrike against local intentionally vulnerable labs (127.0.0.1)"
echo
sleep 1

type_cmd "gqlstrike scan --url http://127.0.0.1:5013/graphql --no-ai --output /tmp/scan.md"
gqlstrike scan --url http://127.0.0.1:5013/graphql --no-ai --output /tmp/scan.md 2>&1 | sed -n '/findings/,$p'
sleep 2

echo
echo "# authz: can bob read alice's objects through another path of the graph?"
type_cmd "python examples/lab_server.py --policy open_node --port 4000 &"
python examples/lab_server.py --policy open_node --port 4000 &
LAB_PID=$!
sleep 1
type_cmd 'gqlstrike authz --url http://127.0.0.1:4000/graphql --identity alice="Authorization: Bearer token-alice" --identity bob="Authorization: Bearer token-bob" --output /tmp/authz.md'
gqlstrike authz --url http://127.0.0.1:4000/graphql \
  --identity alice="Authorization: Bearer token-alice" \
  --identity bob="Authorization: Bearer token-bob" \
  --output /tmp/authz.md 2>&1 | sed -n '/findings/,$p'
sleep 3
kill "$LAB_PID" 2>/dev/null
