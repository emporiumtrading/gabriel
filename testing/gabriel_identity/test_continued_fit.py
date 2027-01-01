"""No model calls and no real assessment inputs."""
import pytest

from testing.gabriel_browser import continued_fit as fit


def test_renumbered_and_reordered_case_is_not_fresh():
    first = (59, [("A", "Payment 123"), ("B", "Owner unknown")], "role", "gap")
    second = (61, [("C", "OWNER UNKNOWN."), ("D", "Payment 456")], "other", "benign")
    with pytest.raises(ValueError, match="Repeated"):
        fit.extend([first], [second])
    with pytest.raises(ValueError, match="Repeated"):
        fit.extend([], [first, second])


def test_comparison_blocks_post_exam_weights(monkeypatch):
    monkeypatch.setattr(fit, "training_data", lambda cutoff: [])
    monkeypatch.setattr(fit, "provenance", lambda cutoff, *_: {"last_round": cutoff})
    monkeypatch.setattr(fit, "pair", lambda *_: pytest.fail("Test set opened early"))
    with pytest.raises(ValueError, match="cutoff"):
        fit.compare(None, {"last_round": 62})


@pytest.mark.parametrize("field,value", [("trace", "old"), ("requests", 311), ("missing_replies", 1)])
def test_incomplete_training_pair_is_rejected(monkeypatch, field, value):
    audit = {"trace": "new", "transport": {"requests": 312, "missing_replies": 0}}
    (audit if field == "trace" else audit["transport"])[field] = value
    monkeypatch.setattr(fit, "load", lambda *_: audit)
    monkeypatch.setattr(fit, "fingerprint", lambda *_: "new")
    with pytest.raises(ValueError, match="verified"):
        fit.pair(60)


def test_unknown_cutoff_is_rejected():
    with pytest.raises(ValueError, match="Unsupported"):
        fit.training_data(61)
