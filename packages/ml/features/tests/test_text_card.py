from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.ml.features.text_card import build_node_text_card


def _node(**overrides: object) -> CuzNode:
    defaults: dict[str, object] = {
        "tenant_id": "acmecorp",
        "node_type": NodeType.SERVER,
        "name": "web-01",
        "confidence_score": 0.9,
        "freshness_score": 0.9,
    }
    defaults.update(overrides)
    return CuzNode(**defaults)  # type: ignore[arg-type]


def test_includes_type_and_name() -> None:
    card = build_node_text_card(_node(node_type=NodeType.USER, name="alice"))
    assert "Type: USER." in card
    assert "Nom: alice." in card


def test_includes_sorted_sources() -> None:
    card = build_node_text_card(_node(sources=["servicenow", "azure"]))
    assert "Sources: azure, servicenow." in card


def test_no_sources_omits_sources_line() -> None:
    card = build_node_text_card(_node(sources=[]))
    assert "Sources:" not in card


def test_includes_dict_criticality_axes_when_present() -> None:
    card = build_node_text_card(_node(attributes={"criticality": {"D": 3, "I": 2, "C": 4, "T": 1}}))
    assert "Criticité DICT: D=3, I=2, C=4, T=1." in card


def test_missing_criticality_axes_are_skipped_not_fabricated() -> None:
    card = build_node_text_card(_node(attributes={"criticality": {"D": 3}}))
    assert "Criticité DICT: D=3." in card
    assert "I=" not in card


def test_only_native_promoted_keys_are_included() -> None:
    """Un attribut non promu (pas dans NATIVE_PROMOTED_KEYS) n'apparaît jamais --
    seuls les attributs déjà jugés pertinents pour la détection sont réutilisés."""
    card = build_node_text_card(
        _node(attributes={"is_admin": True, "some_internal_blob": "should_not_appear"})
    )
    assert "is_admin: true." in card
    assert "some_internal_blob" not in card


def test_criticality_raw_dict_key_excluded_from_generic_loop() -> None:
    """La clé 'criticality' (dict DICT) ne doit jamais apparaître comme attribut
    plat même si elle figurait par erreur dans NATIVE_PROMOTED_KEYS."""
    card = build_node_text_card(_node(attributes={"criticality": {"D": 2}}))
    # Pas de ligne générique "criticality: {...}"
    assert "criticality: {" not in card


def test_long_attribute_value_is_truncated_not_dropped() -> None:
    long_value = "x" * 200
    card = build_node_text_card(_node(attributes={"owner": long_value}))
    assert "owner: " in card
    assert "..." in card
    assert long_value not in card  # tronqué, pas la valeur complète


def test_tags_included_sorted() -> None:
    card = build_node_text_card(_node(tags={"b": "2", "a": "1"}))
    assert "Tags: a=1, b=2." in card


def test_deterministic_same_node_same_card() -> None:
    node = _node(attributes={"is_admin": True}, tags={"env": "prod"}, sources=["azure"])
    assert build_node_text_card(node) == build_node_text_card(node)


def test_different_node_types_produce_different_cards() -> None:
    """Condition nécessaire pour que l'embedding capture le type : deux nœuds
    identiques sauf le type doivent produire des cartes texte distinctes."""
    a = build_node_text_card(_node(node_type=NodeType.SERVER, name="x"))
    b = build_node_text_card(_node(node_type=NodeType.DATABASE, name="x"))
    assert a != b
