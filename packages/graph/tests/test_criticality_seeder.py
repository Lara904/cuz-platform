import json
from unittest.mock import MagicMock

from packages.graph.criticality_seeder import (
    WRITE_CRITICALITY_CYPHER,
    compute_dict_criticality_from_k8s_signals,
    seed_k8s_criticality,
)


def test_privileged_or_root_container_gets_high_integrity() -> None:
    axes = compute_dict_criticality_from_k8s_signals({"privileged": True})
    assert axes["I"] == 4
    axes_root = compute_dict_criticality_from_k8s_signals({"run_as_root": True})
    assert axes_root["I"] == 4


def test_non_privileged_container_gets_baseline_integrity() -> None:
    axes = compute_dict_criticality_from_k8s_signals({})
    assert axes["I"] == 2


def test_publicly_exposed_container_gets_higher_confidentiality() -> None:
    axes = compute_dict_criticality_from_k8s_signals({"is_public_exposed": True})
    assert axes["C"] == 3


def test_non_exposed_container_gets_baseline_confidentiality() -> None:
    axes = compute_dict_criticality_from_k8s_signals({})
    assert axes["C"] == 1


def test_only_i_and_c_axes_are_ever_set_never_d_or_t() -> None:
    """Aucun signal réel ne justifie D/T depuis le connecteur Kubernetes --
    cf. docstring du module : jamais une valeur inventée."""
    axes = compute_dict_criticality_from_k8s_signals(
        {"privileged": True, "is_public_exposed": True}
    )
    assert set(axes.keys()) == {"I", "C"}


def test_empty_tenant_short_circuits_without_writing() -> None:
    session = MagicMock()
    session.run.return_value = MagicMock(data=MagicMock(return_value=[]))
    stats = seed_k8s_criticality(session, "acmecorp")
    assert stats == {"total": 0, "written": 0}
    session.run.assert_called_once()  # seul le fetch, jamais le write


def test_existing_attributes_are_preserved_not_overwritten() -> None:
    """Une attribute 'namespace' déjà présente ne doit jamais disparaître
    quand on fusionne la criticité calculée dedans."""
    fetch_result = MagicMock()
    fetch_result.data.return_value = [
        {
            "id": "pod-1",
            "node_type": "CONTAINER",
            "attributes": json.dumps({"namespace": "default", "privileged": True}),
        }
    ]
    write_result = [{"id": "pod-1"}]

    session = MagicMock()
    session.run.side_effect = [fetch_result, write_result]

    stats = seed_k8s_criticality(session, "acmecorp")
    assert stats == {"total": 1, "written": 1}

    _, write_kwargs = session.run.call_args_list[1]
    row = write_kwargs["rows"][0]
    written_attributes = json.loads(row["attributes_json"])
    assert written_attributes["namespace"] == "default"  # préservé
    assert written_attributes["privileged"] is True  # préservé
    assert written_attributes["criticality"] == {"I": 4, "C": 1}
    assert row["criticality_I"] == 4
    assert row["criticality_C"] == 1


def test_fetch_filters_by_tenant_and_seedable_node_types() -> None:
    session = MagicMock()
    fetch_result = MagicMock()
    fetch_result.data.return_value = []
    session.run.return_value = fetch_result

    seed_k8s_criticality(session, "acmecorp")

    _, kwargs = session.run.call_args_list[0]
    assert kwargs["tenant_id"] == "acmecorp"
    assert kwargs["node_types"] == ["CONTAINER"]


def test_cypher_uses_match_never_merge() -> None:
    """Garde-fou architectural explicite, identique à embedding_writer.py :
    ce module ne crée jamais de nœud."""
    assert "MATCH" in WRITE_CRITICALITY_CYPHER
    assert "MERGE" not in WRITE_CRITICALITY_CYPHER
