#!/usr/bin/env bash
# Scripted terminal demo: real gqlstrike commands against a local companion lab
# (invoice API with 5 planted flaws + a "twin" route per flaw that must stay silent).
# Needs the lab on 127.0.0.1:4010 and the gqlstrike venv active. Localhost only.
set -u
LAB=http://127.0.0.1:4010
SDL=${SDL:-schema.graphql}   # SDL of the lab (introspection is disabled on /vuln and /twin)

type_cmd() {
  printf '\033[1;32m$\033[0m '
  local s="$1" i
  for ((i = 0; i < ${#s}; i++)); do printf '%s' "${s:i:1}"; sleep 0.012; done
  printf '\n'
  sleep 0.4
}

scan() {
  type_cmd "gqlstrike scan --url $LAB/$1/graphql --headers 'Authorization: Bearer token-alice' --no-ai"
  gqlstrike scan --url "$LAB/$1/graphql" --headers "Authorization: Bearer token-alice" \
    --no-ai --output /tmp/inv-scan-$1.md 2>&1 | sed -u -n '/GQLStrike findings/,/^└/p'
}

authz() {
  type_cmd "gqlstrike authz --url $LAB/$1/graphql --identity alice=... --identity bob=... --identity alice-ro=... --readonly-identity alice-ro --schema schema.graphql --seed-ids Organization=10 --allow-writes --mutation updateProfile --mutation approveInvoice --mutation deleteInvoice"
  gqlstrike authz --url "$LAB/$1/graphql" \
    --identity alice="Authorization: Bearer token-alice" \
    --identity bob="Authorization: Bearer token-bob" \
    --identity alice-ro="Authorization: Bearer token-alice-ro" --readonly-identity alice-ro \
    --schema "$SDL" --seed-ids Organization=10 --allow-writes \
    --mutation updateProfile --mutation approveInvoice --mutation deleteInvoice \
    --output /tmp/inv-authz-$1.md --json-out /tmp/inv-authz-$1.json 2>&1 \
    | sed -u -n '/authz findings/,/^Wrote/{/^Wrote/!p};/^No confirmed/p'
}

reset() { type_cmd "curl -s -X POST $LAB/__reset"; curl -s -X POST "$LAB/__reset"; echo; }

clear
echo "# Companion lab (localhost): 5 planted flaws, each with a twin route that must stay silent"
echo "# 1) /vuln  -> flaws present"
sleep 2
reset
scan vuln
sleep 2
clear
echo "# 1) /vuln  -> authorization checks (reads + opt-in writes)"
authz vuln
sleep 7
clear
echo "# 2) /twin  -> same API, same traps, flaws fixed: expect zero findings"
sleep 2
reset
scan twin
sleep 2
authz twin
sleep 4
