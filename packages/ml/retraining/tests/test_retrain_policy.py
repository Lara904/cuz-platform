from datetime import UTC, datetime, timedelta

import pytest

from packages.ml.retraining.model_registry import ModelVersion
from packages.ml.retraining.retrain_policy import decide_retrain

NOW = datetime(2026, 12, 21, 12, tzinfo=UTC)


def _current(nodes: int, edges: int, age: timedelta = timedelta(days=1)) -> ModelVersion:
    return ModelVersion(
        tenant_id="acmecorp",
        version_id="20261220T120000Z",
        created_at=NOW - age,
        trigger="initial",
        real_node_count=nodes,
        real_edge_count=edges,
        synthetic_node_count=6000,
        in_dim=28,
        hid_dim=64,
        num_layers=4,
        epochs=100,
        final_loss=0.1,
    )


def test_no_model_triggers_initial_training():
    d = decide_retrain(None, 361, 500, now=NOW)
    assert d.should_retrain and d.trigger == "initial"


@pytest.mark.parametrize(
    "new_size,expected",
    [
        (1050, False),  # +5,0 % : pas STRICTEMENT plus de 5 %
        (1051, True),  # +5,1 %
        (949, True),  # -5,1 % : une réduction compte autant qu'une croissance
        (960, False),  # -4 %
    ],
)
def test_five_percent_rule_on_real_graph_size(new_size, expected):
    current = _current(400, 600)  # taille 1000
    d = decide_retrain(current, 400, new_size - 400, now=NOW)
    assert d.should_retrain is expected
    if expected:
        assert d.trigger == "graph_size_change"


def test_weekly_rule():
    assert (
        decide_retrain(_current(400, 600, timedelta(days=6, hours=23)), 400, 600, now=NOW).trigger
        == "up_to_date"
    )
    d = decide_retrain(_current(400, 600, timedelta(days=7)), 400, 600, now=NOW)
    assert d.should_retrain and d.trigger == "weekly"


def test_size_rule_takes_precedence_over_weekly_in_reported_trigger():
    d = decide_retrain(_current(400, 600, timedelta(days=10)), 800, 600, now=NOW)
    assert d.trigger == "graph_size_change"


def test_previously_empty_graph():
    assert decide_retrain(_current(0, 0), 0, 0, now=NOW).should_retrain is False
    assert decide_retrain(_current(0, 0), 5, 0, now=NOW).trigger == "graph_size_change"
