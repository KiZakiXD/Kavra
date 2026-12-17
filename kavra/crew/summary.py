# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Mission summary: heuristic by default, LLM when configured.

Set KAVRA_LLM_BASE_URL, KAVRA_LLM_API_KEY and KAVRA_LLM_MODEL to any
OpenAI-compatible endpoint and the summary is written by that model
from the findings list only. Without them, a plain count-based
summary is produced. The model never sees raw traffic and never
decides what gets probed — it only writes prose.
"""

from __future__ import annotations

import json
import os
import urllib.request
from collections import Counter


def heuristic(findings: list[dict]) -> str:
    if not findings:
        return "No findings. The checks that ran came back clean."
    counts = Counter(f["severity"] for f in findings)
    parts = [f"{counts[s]} {s}" for s in
             ("critical", "high", "medium", "low", "info") if counts[s]]
    top = findings[0]
    return (f"{len(findings)} finding(s): {', '.join(parts)}. "
            f"Start with \"{top['title']}\" ({top['severity']}).")


def summarize(findings: list[dict]) -> str:
    base = os.environ.get("KAVRA_LLM_BASE_URL", "").rstrip("/")
    key = os.environ.get("KAVRA_LLM_API_KEY", "")
    model = os.environ.get("KAVRA_LLM_MODEL", "")
    if not (base and key and model):
        return heuristic(findings)
    listing = "\n".join(
        f"- [{f['severity']}] {f['title']}: {f['detail']}" for f in findings)
    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content":
             "You write short, plain summaries of authorized security "
             "check results for the asset owner. No hype, no invented "
             "findings, mention the riskiest item first."},
            {"role": "user", "content": listing or "No findings."},
        ],
        "temperature": 0.2,
    }).encode()
    request = urllib.request.Request(
        f"{base}/chat/completions", data=payload, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            data = json.loads(resp.read())
        return data["choices"][0]["message"]["content"].strip()
    except Exception:
        return heuristic(findings)
