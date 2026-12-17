from kavra.core.store import Store


def test_finding_upsert_dedupes_by_check_key():
    store = Store(":memory:")
    mission_id = store.create_mission("m", "https://example.com", ["example.com"])
    draft = {"check_key": "missing-hsts", "title": "t", "severity": "medium",
             "category": "headers", "detail": "d", "evidence": "e"}
    first = store.upsert_finding(mission_id, draft)
    second = store.upsert_finding(mission_id, draft)
    assert first == second
    assert len(store.list_findings(mission_id)) == 1


def test_ledger_is_append_only_trail():
    store = Store(":memory:")
    mission_id = store.create_mission("m", "https://example.com", ["example.com"])
    store.log(mission_id, "operator", "started")
    store.log(mission_id, "verifier", "retest", "confirmed")
    events = [e["event"] for e in store.list_ledger(mission_id)]
    assert events == ["started", "retest"]
