# DEC-053 : enrichissements et arêtes par correspondance (unitaires, sans Neo4j).
import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from packages.core.models.enums import NodeType
from packages.core.models.events import (
    EventType,
    MatchedEdge,
    NodeEnrichment,
    NodeMatch,
    NodeRef,
    NormalizedEvent,
)
from packages.core.models.node import CuzNode
from packages.entity_resolution.merger import NodeMerger
from packages.entity_resolution.owner_linker import OwnerLinker
from packages.entity_resolution.resolver import DeterministicResolver
from packages.graph import writer as writer_mod
from packages.graph.enrichment import MatchReport, filter_native, merge_enrichments

NOW = datetime(2026, 12, 24, tzinfo=UTC)


def test_node_match_requires_a_criterion_and_noderef_exactly_one_side():
    with pytest.raises(ValueError):
        NodeMatch(node_types=["SERVER"])
    with pytest.raises(ValueError):
        NodeRef()
    with pytest.raises(ValueError):
        NodeRef(id="a", match=NodeMatch(node_types=["SERVER"], name="x"))


def test_merge_keeps_other_enrichments_and_replaces_same_key():
    first = merge_enrichments(None, "observability", "observability", {"scrape_healthy": True}, NOW)
    both = merge_enrichments(first, "secrets", "secrets_manager", {"secret_count": 2}, NOW)
    again = merge_enrichments(
        both, "observability", "observability", {"scrape_healthy": False}, NOW
    )
    data = json.loads(again)
    assert set(data) == {"observability", "secrets"}
    assert data["observability"]["scrape_healthy"] is False
    assert data["secrets"]["source"] == "secrets_manager"


def test_native_properties_are_whitelisted():
    assert filter_native({"scrape_healthy": True, "secret_count": None}) == {"scrape_healthy": True}
    with pytest.raises(ValueError, match="non autorisées"):
        filter_native({"has_mfa": True})  # un enrichissement ne réécrit jamais has_mfa


def _writer(monkeypatch, resolved: list[list[str]]):
    w = object.__new__(writer_mod.GraphWriter)
    w.resolver = DeterministicResolver()
    w.merger = NodeMerger(w.resolver)
    w.owner_linker = OwnerLinker(owner_mapping={})
    w._pending_repos = {}
    w.producer = MagicMock()
    w.mutation_delivery_failures = 0
    w.match_report = MatchReport()
    answers = iter(resolved)
    monkeypatch.setattr(writer_mod, "resolve_match", lambda s, t, m: next(answers))
    applied: list[tuple] = []
    monkeypatch.setattr(writer_mod, "apply_enrichment", lambda *a, **k: applied.append(a))
    return w, applied


def _event(**kw) -> bytes:
    return (
        NormalizedEvent(
            event_id="e",
            raw_event_id="r",
            tenant_id="t",
            source=kw.pop("source", "ea_tool"),
            event_type=EventType.NODE_UPDATED,
            timestamp=NOW,
            **kw,
        )
        .model_dump_json()
        .encode()
    )


def _fallback(conf: float = 0.8) -> CuzNode:
    return CuzNode(
        id="ea_tool:ea/X",
        tenant_id="t",
        node_type=NodeType.APPLICATION,
        name="X",
        external_id="ea/X",
        confidence_score=conf,
        freshness_score=1.0,
        sources=["ea_tool"],
    )


def _enrichment(fallback: CuzNode | None = None) -> NodeEnrichment:
    return NodeEnrichment(
        key="ea_tool",
        target=NodeMatch(node_types=["APPLICATION"], name="X"),
        data={"owner": "a"},
        native={"ea_lifecycle": "active"},
        fallback_node=fallback,
    )


def test_single_match_is_enriched_and_published(monkeypatch):
    w, applied = _writer(monkeypatch, [["servicenow:1"]])
    w.process_event(MagicMock(), _event(enrichment=_enrichment(_fallback())))
    assert applied[0][2:5] == ("servicenow:1", "ea_tool", "ea_tool")
    assert w.match_report.enriched == {"ea_tool": 1}
    assert w.producer.produce.called  # mutation publiée (détection réactive)


def test_no_match_writes_the_fallback_node(monkeypatch):
    w, applied = _writer(monkeypatch, [[]])
    session = MagicMock()
    w.process_event(session, _event(enrichment=_enrichment(_fallback())))
    assert not applied
    cypher, params = session.run.call_args.args[0], session.run.call_args.kwargs
    assert "MERGE (n:CuzNode" in cypher and params["external_id"] == "ea/X"
    assert w.match_report.created_fallback == {"ea_tool": 1}


def test_low_confidence_fallback_is_quarantined_not_written(monkeypatch):
    w, _ = _writer(monkeypatch, [[]])
    session = MagicMock()
    w.process_event(session, _event(enrichment=_enrichment(_fallback(conf=0.5))))
    assert not session.run.called
    assert "cuz.quarantine.t" in w.producer.produce.call_args.kwargs["topic"]


def test_ambiguous_or_absent_target_is_reported_never_guessed(monkeypatch):
    w, applied = _writer(monkeypatch, [["a", "b"], []])
    w.process_event(MagicMock(), _event(enrichment=_enrichment()))
    w.process_event(MagicMock(), _event(enrichment=_enrichment()))
    assert not applied
    assert w.match_report.unresolved["ea_tool"][0].startswith("ambigu")
    assert w.match_report.unresolved["ea_tool"][1].startswith("aucun nœud")
    assert any("2 non résolu(s)" in line for line in w.match_report.lines())


def test_matched_edge_written_only_when_both_ends_resolve(monkeypatch):
    w, _ = _writer(monkeypatch, [["entra_id:u1"], []])
    me = MatchedEdge(
        edge_type="OWNED_BY",
        source=NodeRef(id="saas:notion"),
        target=NodeRef(match=NodeMatch(node_types=["USER"], upn_local_part="djana.dev")),
        sources=["expense", "entra_id"],
    )
    session = MagicMock()
    w.process_event(session, _event(source="expense", matched_edge=me))
    params = session.run.call_args.kwargs
    assert (params["source_id"], params["target_id"], params["edge_type"]) == (
        "saas:notion",
        "entra_id:u1",
        "OWNED_BY",
    )
    session.reset_mock()
    w.process_event(session, _event(source="expense", matched_edge=me))
    assert not session.run.called
    assert w.match_report.edges_written == {"OWNED_BY": 1}
    assert len(w.match_report.edges_unresolved["OWNED_BY"]) == 1


def test_mutation_router_routes_enrichment_on_its_native_properties():
    from packages.detection.mutation_router import affected_rule_ids

    ev = NormalizedEvent.model_validate_json(
        _event(
            source="secrets_manager",
            enrichment=NodeEnrichment(
                key="secrets",
                target=NodeMatch(node_types=["APPLICATION"], name="b"),
                native={"stale_secret_count": 1},
            ),
        )
    )
    assert "SECRET-STALE-001" in affected_rule_ids(ev)
    fallback_ev = NormalizedEvent.model_validate_json(_event(enrichment=_enrichment(_fallback())))
    assert "SHADOW-IT-001" in affected_rule_ids(fallback_ev)  # nouveau nœud possible
