# GQLStrike

GraphQL security auditing tool with heuristic analysis, optional **Ollama**-powered reporting, and **multi-path authorization testing** (`gqlstrike authz`).

![Demo](docs/demo.gif)

> **Placeholder:** add a screen recording to `docs/demo.gif` (e.g. `gqlstrike scan --url … --no-ai`).

## Disclaimer

**Authorized testing only.** Use GQLStrike only on systems you own or have **explicit written permission** to assess. Unauthorized scanning may violate law and policy. Prefer isolated or staging environments with test accounts.

## Features

- **Introspection** with full schema dump; **suggestion-based enumeration** when introspection is disabled (`Did you mean …` errors).
- **Fuzzing (`scan`):** IDOR/BOLA-style ID substitution, mass-assignment probes, auth-header bypass attempts, JSON **batching** detection, variable injection probes.
- **Authorization (`authz`):** multi-identity testing across **every GraphQL path** to an object (named query, Relay `node`/`nodes`, nested fields), aliased probes with a **control** alias, field-level classification (self / denied / BOLA / BOPLA / public / inconclusive), anonymous replay to drop public objects, and a **mission evidence pack** (masked headers, curl, raw HTTP, Markdown / JSON / SARIF, coverage gaps).
- **Analysis:** response size/structure comparison, verbose GraphQL error detection, heuristic **CVSS-like** scores and **confidence** levels.
- **AI reports (scan):** `qwen2.5-coder:7b` via local [Ollama](https://ollama.com/) with **template fallback** if the API is down.
- **CLI:** [Click](https://click.palletsprojects.com/) + [Rich](https://rich.readthedocs.io/), `--proxy` for Burp, `--delay` for rate limiting, optional **robots.txt** respect on `scan`.

### Differentiating `authz` ideas

1. **One object, every path** — named queries, Relay `node(id:)`, lists, and nested selections in one aliased probe.
2. **Field-level verdicts** — reads GraphQL `data` / `errors` (HTTP 200 is not enough); anonymous + control aliases cut false positives.
3. **Replayable proof** — each finding ships with query, variables, masked headers, curl and raw HTTP for Burp.

## Requirements

- Python **3.10+**
- Optional: **Ollama** at `http://localhost:11434` with `qwen2.5-coder:7b` pulled (`ollama pull qwen2.5-coder:7b`)

## Installation

```bash
cd gqlstrike
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
# for tests:
pip install -e ".[dev]"
```

## Usage

### Scan (misconfig / fuzz)

```bash
# Basic scan (uses Ollama if available)
gqlstrike scan --url http://127.0.0.1:4000/graphql

# Custom headers
gqlstrike scan --url http://127.0.0.1:4000/graphql --headers "Authorization: Bearer TOKEN"

# Burp Suite upstream proxy + rate limit + template report
gqlstrike scan --url http://127.0.0.1:4000/graphql \
  --proxy http://127.0.0.1:8080 --delay 0.5 --no-ai --json-out findings.json
```

### Authz (multi-path authorization)

Provide **at least two** test identities you control. Examples use loopback only.

```bash
gqlstrike authz --url http://127.0.0.1:4000/graphql \
  --identity alice="Authorization: Bearer TOKEN_ALICE" \
  --identity bob="Authorization: Bearer TOKEN_BOB" \
  --output authz-report.md \
  --json-out authz-findings.json \
  --sarif-out authz.sarif

# Shorthand (names a / b)
gqlstrike authz --url http://127.0.0.1:4000/graphql \
  --auth-a "Authorization: Bearer TOKEN_A" \
  --auth-b "Authorization: Bearer TOKEN_B"

# Schema file when introspection is disabled (SDL or introspection JSON)
gqlstrike authz --url http://127.0.0.1:4000/graphql \
  --identity alice="Authorization: Bearer TOKEN_ALICE" \
  --identity bob="Authorization: Bearer TOKEN_BOB" \
  --schema ./schema.graphql

# Disable anonymous public-object control
gqlstrike authz --url http://127.0.0.1:4000/graphql \
  --identity alice="Authorization: Bearer TOKEN_ALICE" \
  --identity bob="Authorization: Bearer TOKEN_BOB" \
  --no-anon
```

`--anon` (default) replays the same probe without credentials. If the anonymous run returns the same object, it is treated as **public**, not a BOLA finding.

### Module invocation

```bash
python -m gqlstrike scan --url http://127.0.0.1:4000/graphql --no-ai
python -m gqlstrike authz --url http://127.0.0.1:4000/graphql \
  --auth-a "Authorization: Bearer A" --auth-b "Authorization: Bearer B"
```

## Project layout

```
gqlstrike/
├── core/
│   ├── introspection.py
│   ├── fuzzer.py
│   ├── analyzer.py
│   ├── ai_reporter.py
│   ├── identity.py          # authz identities + masking + transport
│   ├── schema_model.py      # walkable schema
│   ├── id_harvest.py        # object IDs + Relay global IDs
│   ├── path_graph.py        # access paths (direct/node/nested)
│   ├── probe_builder.py     # aliased multi-path probes
│   ├── authz_classify.py    # verdicts
│   ├── authz.py             # orchestrator
│   └── lab_schema.py        # in-process GraphQL lab (tests only)
├── payloads/
├── output/
│   ├── reporter.py
│   └── authz_reporter.py
├── cli.py
└── ...
```

## Tests

```bash
pip install -e ".[dev]"
pytest
```

Tests use an in-process GraphQL lab (no network): policies `protected`, `open_node`, `open_nested`, and `public`.

## License

MIT — see [LICENSE](LICENSE).
