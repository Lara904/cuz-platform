# packages/loaders/tests/test_third_party_lei_loader.py
import json

from packages.loaders.third_party_lei_loader import build_lei_update_events

FIXTURE = "tests/fixtures/acmecorp_third_party_lei.csv"


class _FakeResult:
    def __init__(self, rows: list[dict]):
        self._rows = rows

    def data(self) -> list[dict]:
        return self._rows


class _FakeSession:
    """Simule session.run() pour READ_NODE_CYPHER : une ligne par external_id connu."""

    def __init__(self, nodes_by_ref: dict[str, dict]):
        self._nodes = nodes_by_ref

    def run(self, _query: str, **params):
        ref = params["ref"]
        node = self._nodes.get(ref)
        return _FakeResult([node] if node else [])


def _node_record(node_id: str, external_id: str, attrs: dict) -> dict:
    return {
        "id": node_id,
        "external_id": external_id,
        "node_type": "THIRD_PARTY",
        "name": external_id,
        "confidence_score": 0.9,
        "freshness_score": 0.9,
        "sources": ["servicenow"],
        "attributes_json": json.dumps(attrs),
        "tags_json": json.dumps({}),
    }


def test_lei_is_merged_without_wiping_existing_attributes():
    session = _FakeSession(
        {
            "Acme-Payment-SaaS": _node_record(
                "n-pay",
                "Acme-Payment-SaaS",
                {"vendor": "PaySaaS SAS", "criticality_raw": "critical"},
            ),
            "Acme-HR-SaaS": _node_record("n-hr", "Acme-HR-SaaS", {"vendor": "HRCloud"}),
        }
    )
    events, skipped = build_lei_update_events("acmecorp", FIXTURE, session)
    assert skipped == []
    assert len(events) == 2
    by_ref = {e.node.external_id: e.node for e in events if e.node is not None}
    assert by_ref["Acme-Payment-SaaS"].attributes == {
        "vendor": "PaySaaS SAS",
        "criticality_raw": "critical",
        "lei": "TESTACMEPAYSAAS00010",
    }
    assert by_ref["Acme-HR-SaaS"].attributes["vendor"] == "HRCloud"
    assert by_ref["Acme-HR-SaaS"].attributes["lei"] == "TESTACMEHRSAAS000089"


def test_unknown_or_ambiguous_provider_is_skipped_not_invented():
    session = _FakeSession({})  # aucun nœud connu
    events, skipped = build_lei_update_events("acmecorp", FIXTURE, session)
    assert events == []
    assert len(skipped) == 2
