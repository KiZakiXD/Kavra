# Contributing

```bash
python3 -m venv .venv
.venv/bin/pip install pytest
.venv/bin/python -m pytest -q
```

New probes go in `kavra/probes/`, get a route entry in
`kavra/crew/navigator.py`, a retest mapping in
`kavra/crew/verifier.py`, and a test. Probes must stay read-only
GETs, respect the scope guard and budget, and confirm hits by
content where a status code alone could lie.
