# GQLStrike

[![CI](https://github.com/aitkhouya/gqlstrike/actions/workflows/ci.yml/badge.svg)](https://github.com/aitkhouya/gqlstrike/actions/workflows/ci.yml)

**GQLStrike is a command-line tool for testing the security of GraphQL APIs.**
Its main feature, `gqlstrike authz`, checks **authorization**: can one user read another user's objects or sensitive fields, through *any* path of the GraphQL graph?

> **Authorized testing only.** Use GQLStrike only on systems you own or have **explicit written permission** to assess. Unauthorized scanning may violate law and policy. Prefer isolated or staging environments with test accounts. The examples below target a local lab on `127.0.0.1`.

![GQLStrike demo: scan on DVGA, authz on the local lab](docs/demo.gif)

The demo is a real run against the two local labs described below (`docs/demo.sh` replays it; `docs/demo.cast` is the asciinema recording).

---

## Why `authz`?

In REST, one object usually has one URL. In GraphQL, the same object can often be reached in several ways:

- a named query: `user(id: "1")`
- the Relay global resolver: `node(id: "VXNlcjox")` / `nodes(ids: [...])`
- a list: `users { ... }`
- a nested field: `organization { members { email } }`

If the access check is written in one resolver but not in another, data leaks through the "other door".
This is the class of bugs called **BOLA** (OWASP API1:2023) and **BOPLA** (OWASP API3:2023).

`gqlstrike authz` tests **every path it finds to the same object**, for **every pair of test identities**, and gives a verdict **per path and per field**.

## Install (Linux)

Requirements: Python 3.10+ (CI runs 3.11, 3.12 and 3.13), `git`. Docker is optional and only needed for the DVGA lab.

```bash
git clone https://github.com/aitkhouya/gqlstrike.git && cd gqlstrike
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
gqlstrike --help
```

## Local labs

Run GQLStrike against these intentionally vulnerable targets only (loopback, no third-party system).

| Lab | What it is | Used for |
| --- | --- | --- |
| [DVGA](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application) | Damn Vulnerable GraphQL Application, started with Docker Compose (`lab/docker-compose.yml`) on `127.0.0.1:5013` | `gqlstrike scan` |
| GQLStrike lab | Small in-memory GraphQL API with four access policies (`examples/lab_server.py`) on `127.0.0.1:4000` | `gqlstrike authz`, tests |

### Lab 1: DVGA and `scan`

```bash
make lab                      # docker compose up -d, waits until the API answers
make scan-lab                 # writes out/scan-report.md and out/scan-findings.json
make lab-down                 # stop the lab
```

Without Docker, `make lab-local` runs DVGA from a Python 3.10 environment created with [uv](https://docs.astral.sh/uv/) (`lab/run_dvga_local.sh`; it clones DVGA into `lab/.dvga/`). Then run `make scan-lab` in another terminal.

> `scan` sends mutations (`editPaste`, `deletePaste`, ...) with test values. That changes data on the target: restart the lab to reset DVGA.

Real result of `make scan-lab` on a fresh DVGA (full reports in [`examples/reports/`](examples/reports)):

```text
┏━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ CVSS ┃ Title                                         ┃
┡━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH     │  8.4 │ Potential IDOR/BOLA on mutation `editPaste`   │
│ HIGH     │  8.4 │ Potential IDOR/BOLA on mutation `deletePaste` │
│ MEDIUM   │  5.4 │ GraphQL batching/array endpoint accepted      │
│ MEDIUM   │  4.9 │ GraphQL schema exposed via introspection      │
└──────────┴──────┴───────────────────────────────────────────────┘
```

These are the findings `scan` can confirm from its probes. DVGA contains other weaknesses that `scan` does not test.

### Lab 2: GQLStrike lab and `authz`

The lab serves the in-process schema (`gqlstrike/core/lab_schema.py`, also used by the tests) over HTTP on loopback.

```bash
# Start the lab (policy "open_node": user(id:) is protected, node(id:) is not)
python examples/lab_server.py --policy open_node --port 4000

# In another terminal, test with two lab accounts
gqlstrike authz --url http://127.0.0.1:4000/graphql \
  --identity alice="Authorization: Bearer token-alice" \
  --identity bob="Authorization: Bearer token-bob" \
  --output authz-report.md --json-out authz-findings.json --sarif-out authz.sarif
```

`make authz-demo` does the same and writes into `out/`. Reports from a real run are in [`examples/reports/`](examples/reports) (`authz-lab.md`, `.json`, `.sarif`).

### Example output (local lab, `open_node` policy)

Captured from a real run of the command above on 5 December 2026.

Terminal summary:

```text
                            GQLStrike authz findings
┏━━━━━━┳━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Sev  ┃ Cat  ┃ Path  ┃ Title                                                  ┃
┡━━━━━━╇━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH │ bola │ node  │ BOLA: bob reads alice's User via node path `node:User` │
├──────┼──────┼───────┼────────────────────────────────────────────────────────┤
│ HIGH │ bola │ nodes │ BOLA: bob reads alice's User via nodes path            │
│      │      │       │ `nodes:User`                                           │
├──────┼──────┼───────┼────────────────────────────────────────────────────────┤
│ HIGH │ bola │ node  │ BOLA: alice reads bob's User via node path `node:User` │
├──────┼──────┼───────┼────────────────────────────────────────────────────────┤
│ HIGH │ bola │ nodes │ BOLA: alice reads bob's User via nodes path            │
│      │      │       │ `nodes:User`                                           │
└──────┴──────┴───────┴────────────────────────────────────────────────────────┘
Coverage gaps: 2 (see report)
Wrote authz-report.md
Wrote authz-findings.json
Wrote authz.sarif
```

The probe that `bob` sent (one HTTP request, one alias per path, plus a `control` alias on bob's own object):

```graphql
query AuthzProbe($id_control: ID!, $id_0: ID!, $id_1: ID!, $id_2: ID!) {
  control: user(id: $id_control) { id __typename email role orgId }
  p0_node_User: node(id: $id_0) { ... on User { id __typename email role orgId } }
  p1_nodes_User: nodes(ids: [$id_1]) { ... on User { id __typename email role orgId } }
  p2_direct_User: user(id: $id_2) { id __typename email role orgId }
}
```

The lab's answer: the direct path is denied, but `node` and `nodes` return alice's data.

```json
{"data": {"control": {"id": "2", "email": "bob@example.com", ...},
          "p0_node_User": {"id": "1", "email": "alice@example.com", ...},
          "p1_nodes_User": [{"id": "1", "email": "alice@example.com", ...}],
          "p2_direct_User": null},
 "errors": [{"message": "Forbidden", "path": ["p2_direct_User"]}]}
```

With `--policy protected`, the same command prints `No confirmed BOLA/BOPLA leaks in this run.`

## How `authz` works

1. **Schema** — introspection, or a schema file (`--schema`, SDL or introspection JSON). If introspection is disabled, field suggestions (`Did you mean …`) give a partial schema.
2. **Path graph** — for each object type: direct queries with an ID argument, `node` / `nodes`, lists, nested fields (depth `--max-depth`, default 3, cycles avoided).
3. **ID harvesting** — each identity collects its own object IDs (including Relay global IDs, base64 `Type:id`), and nested parent ids from `me { organization { id } }` (or `--seed-ids`).
4. **Aliased probe** — for each pair (victim, attacker): one GraphQL request with one alias per path to the victim's object, and a `control` alias on the attacker's own object.
5. **Anonymous replay** (`--anon`, on by default) — if an unauthenticated request gets the same object, it is **public**, not a leak.
6. **Classification (values, not shape)** — a sensitive field that is `null` with a Forbidden/authorization error at `errors[].path` is **access denied**, not a leak. gqlstrike compares attacker-visible values to the owner's baseline. HTTP 200 with an object shell (`id`/`number` present, secrets null) is not a finding.
7. **Evidence pack** — Markdown, JSON, optional SARIF 2.1.0, with masked headers, query, variables, response, curl and raw HTTP.

### Verdicts

| Outcome | Meaning |
| --- | --- |
| `ALLOWED_OWN` | The identity reads its own object (expected). |
| `DENIED` | Access refused (expected for someone else's object). |
| `LEAK_OBJECT` | Another identity's object is returned → **BOLA** (API1:2023). |
| `LEAK_FIELD` | Sensitive fields of another identity leak, e.g. via an alternate or nested path → **BOPLA** (API3:2023). |
| `PUBLIC` | The anonymous replay returns the same data → not reported as a leak. |
| `INCONCLUSIVE` | The `control` alias failed (bad token or ID) → no conclusion. |

Default sensitive field names include `email`, `phone`, `password`, `token`, `secret`, `iban`, `role`, `memo`, `amount`, and similar. Add more with `--sensitive-fields`.

Every report ends with **coverage gaps**: what could not be tested. An empty findings list does not mean the API is free of authorization bugs.

## Other command: `scan`

`gqlstrike scan` looks for common GraphQL misconfigurations:

- introspection dump, or suggestion-based enumeration when introspection is disabled (reports a LOW finding when suggestions stay on while introspection is off);
- fuzzing of mutations: ID substitution (IDOR/BOLA-style), undeclared-property probes on input-object arguments (mass assignment), auth-header bypass attempts, JSON batching detection, variable injection probes. A probe counts only when the server returns non-null data without GraphQL errors;
- heuristic analysis (response size and structure, verbose errors) with CVSS-like scores;
- optional report written by a local [Ollama](https://ollama.com/) model (`qwen2.5-coder:7b`), with a template fallback (`--no-ai`).

```bash
gqlstrike scan --url http://127.0.0.1:5013/graphql --no-ai --json-out findings.json
```

## Usage reference

```bash
gqlstrike --help
gqlstrike scan --help
gqlstrike authz --help
```

Common `authz` options:

| Option | Purpose |
| --- | --- |
| `--identity name="Header: value"` | A test identity (repeatable, at least two). |
| `--auth-a` / `--auth-b` | Shorthand for two identities named `a` and `b`. |
| `--anon / --no-anon` | Anonymous replay to drop public objects (default: on). |
| `--schema PATH` | SDL or introspection JSON when introspection is disabled. |
| `--max-depth N` | Max nested path depth (default 3). |
| `--sensitive-fields a,b` | Extra sensitive field names. |
| `--seed-ids Type=id` | Seed object ids for nested paths (repeatable), e.g. `Organization=10`. |
| `--allow-writes` | **Opt-in.** Call allowlisted mutations. Mutates the target. Off by default. |
| `--mutation NAME` | Mutation allowlist entry (repeatable). Required with `--allow-writes`. |
| `--readonly-identity NAME` | Mark a `--identity` as read-only for BFLA write tests. |
| `--output`, `--json-out`, `--sarif-out` | Markdown, JSON and SARIF reports. |
| `--proxy URL` | Send traffic through a proxy such as Burp Suite (`http://127.0.0.1:8080`). |
| `--delay SECONDS` | Delay between requests. |

Secrets in headers (`Authorization`, cookies, API keys, JWT-like values) are masked in all reports.

## Requirements

- Python **3.10+**
- Optional, for `scan` AI reports: [Ollama](https://ollama.com/) on `http://localhost:11434` with `qwen2.5-coder:7b`
- Optional, for the DVGA lab: Docker with Compose, or `uv` and `git` for `make lab-local`

## Tests

```bash
pytest -q
```

The suite (39 tests) needs no external network and no Docker (one optional live test skips if the invoice lab is down). Authorization tests use the in-process lab, with four access policies:

| Policy | Behaviour of the lab | Expected result |
| --- | --- | --- |
| `protected` | Every path checks ownership | No leak |
| `open_node` | `user(id:)` checks ownership, `node(id:)` does not | Leak via `node` / `nodes` |
| `open_nested` | Direct access denied, `organization.members` leaks | Leak via nested path |
| `public` | Everything readable | Reported as public, not as a leak |

Other tests cover identity parsing, secret masking, curl / raw HTTP generation, Relay global IDs, path enumeration, probe building, classification, report export (Markdown, JSON, SARIF 2.1.0), the `scan` probes (validation errors must not become findings) and the `authz` command end to end over HTTP on loopback.

GitHub Actions (`.github/workflows/ci.yml`) runs the suite on Python 3.11, 3.12 and 3.13.

## Project layout

```
gqlstrike/
├── cli.py                    # Click commands: scan, authz
├── core/
│   ├── introspection.py      # introspection + suggestion enumeration
│   ├── fuzzer.py             # scan probes
│   ├── analyzer.py           # scan heuristics
│   ├── ai_reporter.py        # optional Ollama report
│   ├── identity.py           # authz identities, secret masking, transport
│   ├── schema_model.py       # walkable schema
│   ├── id_harvest.py         # object IDs + Relay global IDs
│   ├── path_graph.py         # access paths (direct / node / nested)
│   ├── probe_builder.py      # aliased multi-path probes
│   ├── authz_classify.py     # verdicts (value-based)
│   ├── authz.py              # orchestrator
│   ├── authz_writes.py       # opt-in mutation checks (mass assignment / BFLA)
│   └── lab_schema.py         # in-process vulnerable lab (tests and demo)
├── output/
│   ├── reporter.py           # scan reports
│   └── authz_reporter.py     # authz Markdown / JSON / SARIF
└── payloads/                 # scan payloads (JSON)
examples/
├── lab_server.py             # serves the in-process lab on 127.0.0.1
└── reports/                  # real scan (DVGA) and authz (lab) reports
lab/
├── docker-compose.yml        # DVGA on 127.0.0.1:5013
└── run_dvga_local.sh         # DVGA without Docker (uv + Python 3.10)
docs/                         # demo.gif/.cast/.sh (DVGA), demo-invoice-lab.gif/.cast/.sh
tests/                        # pytest suite
Makefile                      # install, test, lab, scan-lab, authz-demo
```

### Opt-in write checks (`--allow-writes`)

Off by default. When enabled, gqlstrike only calls mutations you list with `--mutation`, and
**proves** a finding with a three-phase read-back (owner baseline → attacker mutation → owner
re-read). The mutation response echo alone is never enough (mass assignment twin trap).

```bash
gqlstrike authz --url http://127.0.0.1:4010/vuln/graphql --schema schema.graphql \
  --identity alice="Authorization: Bearer token-alice" \
  --identity bob="Authorization: Bearer token-bob" \
  --identity alice-ro="Authorization: Bearer token-alice-ro" \
  --readonly-identity alice-ro \
  --allow-writes \
  --mutation updateProfile --mutation approveInvoice --mutation deleteInvoice
```

> **Warning.** `--allow-writes` changes or deletes data on the target. Use only on systems you
> own or have explicit written permission to test. Prefer a disposable local lab and reset
> between runs.

## Benchmark on a harder lab (twin traps)

![GQLStrike on the invoice lab: findings on /vuln, silence on /twin](docs/demo-invoice-lab.gif)

DVGA is useful, but a scanner can look good on it simply by reporting a lot. To measure **false positives** too, I built a small private companion lab (a GraphQL invoice API, localhost only). It is not published yet, so there is no link. It has **5 planted flaws**, and every flaw has a **twin trap**:

- `/vuln/graphql` contains the flaw (and some look-alike traps, for example an object returned with HTTP 200 whose sensitive fields are `null` + `Forbidden`: nothing leaked).
- `/twin/graphql` is the same API with the flaw fixed. A good tool must stay **silent** there.

The five flaws: introspection off but field suggestions on, a nested authorization gap (`organization { members { email } }`), a `node(id:)` leak next to a guarded `invoice(id:)`, mass assignment of `role` (only provable with a read-back, because the response echoes the value), and a read-only token that can still approve and delete other users' invoices.

Measured results (my own runs, 2026-12-07, on the lab running on loopback):

| gqlstrike | planted flaws found on `/vuln` | false positives |
|---|---|---|
| before the fixes in this branch | 0 / 5 | 6 |
| this branch | **5 / 5** | **0** (and 0 findings on `/twin`) |

In the recording above, `scan` reports 1 finding on `/vuln` and `authz --allow-writes` reports 13 findings (several identity pairs per flaw), then both report nothing on `/twin`. The commands are in [`docs/demo-invoice-lab.sh`](docs/demo-invoice-lab.sh); the asciinema recording is [`docs/demo-invoice-lab.cast`](docs/demo-invoice-lab.cast). This is a benchmark on one small lab I wrote myself, not a claim about real-world coverage.

## Limitations

- Write checks are **opt-in** and limited to the mutations you allowlist; they are not a full
  fuzz of every mutation.
- Subscriptions are not covered.
- Without introspection or a schema file, the path graph is limited to what field suggestions reveal.
- Severity scores are heuristic ("CVSS-like"), not official CVSS vectors.

Planned ideas are listed in [`PLAN_AUTHZ_V2.md`](PLAN_AUTHZ_V2.md) (for example import of real operations from HAR / Burp exports).
