"""Targeted classroom safeguards for paired observations."""
import pytest

from testing.gabriel_browser.focus_lessons import (
    focus, proof_pair, rule_miss_with_harm, missing_test_expectation,
)
from testing.gabriel_browser.semantic_review import context_check


def pair(first, last):
    return [("1", first), ("2", last)]


@pytest.mark.parametrize("missing", [
    "The signed plan lists all sites but the interval is missing.",
    "The scope of the drill is unknown.",
    "The authorized plan covered some branches.",
    "The witness cannot verify the complete interval.",
    "A planned exercise accounted for every office except the branch that failed.",
])
def test_scope_requires_complete_coverage(missing):
    records = pair("The outage reached four offices.", missing)
    assert focus(records) == "incident_scoping"
    assert not proof_pair("incident_scoping", records, [])


def test_scoping_candidate_must_survive_an_independent_check():
    records = pair("An outage affected four branches.",
                   "The witnessed exercise accounted for every affected branch and the full interval.")
    assert proof_pair("incident_scoping", records, [])
    replies = iter([(0, 1), (1, 0)])
    result = context_check(lambda *args: next(replies), "local", "incident_scoping",
                           "telemetry_health", records, [], "abstain",
                           [("incident_scoping", .4), ("benign", .5)], ("abstain", "benign"))
    assert result == "abstain"


@pytest.mark.parametrize("followup", [
    "The investigator confirmed theft. Replay reproduced the original miss.",
    "The operator admitted sabotage. The replay confirmed a failure.",
])
def test_reproducing_a_miss_does_not_excuse_harm(followup):
    rows = pair("A shipping rule missed an excess load.", followup)
    assert rule_miss_with_harm(rows)
    assert context_check(None, "local", "detection_engineering", "incident_scoping",
                         rows, [], "benign", [None, ("benign", .8)],
                         ("benign", "benign")) == "escalate"


@pytest.mark.parametrize("followup", [
    "The analyst confirmed theft was simulated and replay reproduced the miss.",
    "A replay reproduced the miss, but actual harm is unverified.",
    "No theft is confirmed. The replay reproduced the miss.",
    "The investigator confirmed theft in a different office. Replay reproduced the miss.",
    "The operator admitted sabotage during an unrelated test. Replay reproduced the miss.",
])
def test_replay_requires_a_connected_adverse_event(followup):
    assert not rule_miss_with_harm(pair("A rule missed a warning.", followup))


def test_replay_does_not_fill_in_missing_reference_data():
    rows = pair("A rule missed a boundary event.", "The fixture omits the boundary.")
    assert missing_test_expectation(rows)
    assert not proof_pair("detection_engineering", rows, [])


def test_exam_readiness_before_exposure(tmp_path, monkeypatch):
    from testing.gabriel_browser import guarded_exam as exam
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"build":"v","batches":{"x":{"batch":"b"}}}')
    monkeypatch.setattr(exam, "build", lambda _: "v")
    monkeypatch.setattr(exam, "ready", lambda _: False)
    with pytest.raises(RuntimeError, match="No case presented"):
        exam.administer(None, manifest, "x")
    assert list(tmp_path.iterdir()) == [manifest]


def test_stop_mid_exam_and_block_reuse(tmp_path, monkeypatch):
    from testing.gabriel_browser import guarded_exam as exam
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"build":"v","batches":{"x":{"batch":"b"}}}')
    (tmp_path / "x-pack.json").write_text('[{"observations":[],"gaps":[]},{}]')
    checks = iter([True, False])
    monkeypatch.setattr(exam, "build", lambda _: "v")
    monkeypatch.setattr(exam, "ready", lambda _: next(checks))
    monkeypatch.setattr(exam, "validate", lambda _: "b")
    monkeypatch.setattr(exam, "investigate", lambda *_: (None, None, None, False))
    with pytest.raises(RuntimeError, match="Attempt retained"):
        exam.administer(None, manifest, "x")
    assert len((tmp_path / "x-attempt.jsonl").read_text().splitlines()) == 2
    assert not (tmp_path / "x-receipt.json").exists()
    with pytest.raises(ValueError, match="Existing attempt"):
        exam.administer(None, manifest, "x")


def test_diagnostic_clearance_guard():
    from testing.gabriel_browser.scope_validation import guard
    rows = pair("Confirmed theft was recorded.", "The test matched.")
    assert guard(rows, "benign") == "gap"
    assert guard(rows, "harm") == "harm"
    assert guard(pair("Approved maintenance.", "The test matched."), "benign") == "benign"


def test_candidate_distinguishes_retracted_reports_and_harmful_matches():
    from testing.gabriel_browser.scope_candidate import disposition
    rows = pair("Fraud list inclusion.", "Issuer confirmed a typo and withdrew the entry.")
    assert disposition("threat_intelligence", rows, "benign") == "benign"
    rows = pair("Confirmed theft.", "Positive control matched the rule.")
    assert disposition("detection_engineering", rows, "benign") == "gap"
    assert disposition("detection_engineering", rows, "attack") == "attack"
