# How Kavra is put together

A mission is one target plus the scope it may touch. The crew is
three small roles around a shared store:

```text
mission -> navigator drafts the route (coverage checklist)
        -> operator runs each task through the guardrails
        -> findings land with evidence
        -> verifier re-runs a check and stamps confirmed/resolved
        -> ledger keeps every step, in order
```

- `kavra/core/` — scope guard and the SQLite store (missions, tasks,
  findings, ledger).
- `kavra/probes/` — the actual checks. DNS, TLS, HTTP baseline,
  sensitive-path exposure. All read-only, all budgeted.
- `kavra/crew/` — navigator (route), operator (execution),
  verifier (retests), summary (heuristic or optional LLM prose).
- `kavra/web/` — stdlib HTTP server + static dashboard.
- `kavra/report/` — markdown export.

No third-party runtime dependencies. Python 3.11+ and SQLite are
the whole stack, so it runs the same on a laptop or a small server.
