# GQLStrike Security Report

> Generated in template mode (Ollama unavailable or disabled).

**Target:** `http://127.0.0.1:5013/graphql`

## Executive Summary

The assessment recorded **4** finding(s): 0 CRITICAL, 2 HIGH (by automated severity heuristics). Validate each item manually before remediation planning.

## Technical Details

| ID | Severity | CVSS | Confidence | Title |
|---|----------|------|-------------|-------|
| `dcd6833ebdf3` | HIGH | 8.4 | medium | Potential IDOR/BOLA on mutation `editPaste` |
| `62e8fccb2a69` | HIGH | 8.4 | medium | Potential IDOR/BOLA on mutation `deletePaste` |
| `0e5f5c8343df` | MEDIUM | 5.4 | low | GraphQL batching/array endpoint accepted |
| `c6c810fe5388` | MEDIUM | 4.9 | low | GraphQL schema exposed via introspection |

### Evidence excerpts

#### Potential IDOR/BOLA on mutation `editPaste`

```
{
  "field": "editPaste",
  "arg": "id",
  "accepted_values": [
    {
      "value": 1,
      "status": 200,
      "clean": true,
      "verbose_error": false,
      "snippet": "{\"data\":{\"editPaste\":{\"__typename\":\"EditPaste\"}}}"
    },
    {
      "value": 2,
      "status": 200,
      "clean": true,
      "verbose_error": false,
      "snippet": "{\"data\":{\"editPaste\":{\"__typename\":\"EditPaste\"}}}"
    }
  ]
}
```

#### Potential IDOR/BOLA on mutation `deletePaste`

```
{
  "field": "deletePaste",
  "arg": "id",
  "accepted_values": [
    {
      "value": 1,
      "status": 200,
      "clean": true,
      "verbose_error": false,
      "snippet": "{\"data\":{\"deletePaste\":{\"__typename\":\"DeletePaste\"}}}"
    },
    {
      "value": 2,
      "status": 200,
      "clean": true,
      "verbose_error": false,
      "snippet": "{\"data\":{\"deletePaste\":{\"__typename\":\"DeletePaste\"}}}"
    },
    {
      "value": 0,
      "status": 200,
      "clean": true,
      "verbose_error": false,
      "snippet": "{\"data\":{\"deletePaste\":{\"__typename\":\"DeletePaste\"}}}"
    },
    {
      "value": -1,
      "status": 200,
      "clean": true,
      "verbose_error": false,
      "snippet": "{\"data\":{\"deletePaste\":{\"__typename\":\"DeletePaste\"}}}"
    }
  ]
}
```

#### GraphQL batching/array endpoint accepted

```
[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]
```

#### GraphQL schema exposed via introspection

```
Introspection query produced schema types/fields in the response
```

## Remediation Advice

- Disable GraphQL introspection in production unless required.
- Enforce object-level and field-level authorization in every resolver.
- Use persisted queries or allow-lists for production clients.
- Rate-limit and authenticate batch endpoints.
- Avoid verbose errors; log details server-side only.

## OWASP API Security References

- [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-api0-2023-broken-object-level-authorization/)


---

## Appendix: Machine-readable summary

- Total findings: 4
