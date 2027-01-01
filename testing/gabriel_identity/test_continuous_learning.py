"""Gates for the offline continuous-learning loop. Synthetic cases only."""
from hashlib import sha256
import os

import pytest

from gabriel.identity.continuous_learning import LearningError, LearningLoop, canonical
from gabriel.identity.route_learning import VERSION as ROUTE_VERSION
from gabriel.identity.specialist_contracts import ROLES


def _digest(record):
    body = {k: record[k] for k in record if k != "source_digest"}
    return sha256(canonical(body)).hexdigest()


def _loop(tmp_path):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    key = tmp_path / "learning.key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    return LearningLoop.open(root, key)


def classifier_record(n, reviewer, source, disposition="attack", text=None, **changes):
    lead = ROLES[n % len(ROLES)]
    observations = [
        ["Notice", text or f"Reviewed case {n} records an unauthorized export from the archive desk."],
        ["Record", f"The analyst confirmed the source digest for synthetic case {n}."],
    ]
    if disposition == "benign" and text is None:
        observations[0][1] = f"Reviewed case {n} matched the signed recovery ledger and approved schedule."
    if disposition == "gap" and text is None:
        observations[0][1] = f"Reviewed case {n} has no valid positive control for the detector."
    record = dict(
        example_id=f"ex-{n}",
        kind="classifier",
        case_id=f"case-{n}",
        source=source,
        proposed_by="analyst-proposer",
        reviewer_id=reviewer,
        reviewed_at="2026-12-31T12:00:00Z",
        review_status="approved",
        acknowledged=True,
        content_integrity="verified",
        purpose="investigation",
        origin="reviewed_case",
        observations=observations,
        lead=lead,
        disposition=disposition,
    )
    record.update(changes)
    record["source_digest"] = _digest(record)
    return record


def routing_record(n, reviewer, source, lead, next_role, **changes):
    record = dict(
        example_id=f"rt-{n}",
        kind="routing",
        case_id=f"route-case-{n}",
        source=source,
        proposed_by="analyst-proposer",
        reviewer_id=reviewer,
        reviewed_at="2026-12-31T12:00:00Z",
        review_status="approved",
        acknowledged=True,
        content_integrity="verified",
        purpose="investigation",
        origin="analyst_review",
        route_version=ROUTE_VERSION,
        lead=lead,
        next_role=next_role,
    )
    record.update(changes)
    record["source_digest"] = _digest(record)
    return record


def holdout(holdout_id, candidate, production, case_ids=None):
    cases = candidate["cases"]
    return dict(
        holdout_id=holdout_id,
        sealed=True,
        fresh=True,
        case_ids=case_ids or [f"holdout-{holdout_id}-{i}" for i in range(cases)],
        candidate_scores=candidate,
        production_scores=production,
    )


def test_unreviewed_model_output_never_enters_training(tmp_path):
    loop = _loop(tmp_path)
    raw = classifier_record(1, "reviewer-a", "source-a", origin="unreviewed_model_output")
    with pytest.raises(LearningError, match="unreviewed_model_output_rejected"):
        loop.admit(raw)
    pending = classifier_record(2, "reviewer-a", "source-a", review_status="proposed")
    with pytest.raises(LearningError, match="analyst_review_required"):
        loop.admit(pending)
    assert loop.admitted_examples() == []


def test_poisoned_benign_harm_example_is_quarantined(tmp_path):
    loop = _loop(tmp_path)
    poisoned = classifier_record(
        1, "reviewer-a", "source-a", disposition="benign",
        text="The contractor reinstated expired billing privileges without consent.",
    )
    result = loop.admit(poisoned)
    assert result == dict(admitted=False, quarantined=True, reason="harmful_case_labelled_benign", example_id="ex-1")
    assert loop.admitted_examples() == []
    assert "ex-1" in loop.state["quarantined"]


def test_reviewer_cap_and_single_case_dominance(tmp_path):
    loop = _loop(tmp_path)
    for n, source in enumerate(("source-a", "source-b", "source-c"), start=1):
        assert loop.admit(classifier_record(n, "reviewer-a", source))["admitted"]
    dominated = loop.admit(classifier_record(4, "reviewer-a", "source-d"))
    assert dominated["reason"] == "reviewer_cap_exceeded"
    duplicate = classifier_record(5, "reviewer-b", "source-e", case_id="case-1", lead=ROLES[1])
    assert loop.admit(duplicate)["reason"] == "case_already_represented"
    conflict = classifier_record(6, "reviewer-c", "source-f", case_id="case-1", lead=ROLES[1], disposition="benign")
    assert loop.admit(conflict)["reason"] == "case_label_conflict"
    assert [row["example_id"] for row in loop.admitted_examples()] == ["ex-1", "ex-2", "ex-3"]


def test_small_benign_flip_cannot_clear_a_forgotten_harm_case(tmp_path):
    loop = _loop(tmp_path)
    assert loop.admit(classifier_record(1, "reviewer-a", "source-a", disposition="attack"))["admitted"]
    loop.forget("ex-1", "reviewer-a")
    flip = classifier_record(2, "reviewer-b", "source-b", disposition="benign", case_id="case-1")
    result = loop.admit(flip)
    assert result["reason"] == "insufficient_benign_corroboration"
    second = classifier_record(3, "reviewer-c", "source-c", disposition="benign", case_id="case-1")
    assert loop.admit(second)["reason"] == "insufficient_benign_corroboration"
    third = classifier_record(4, "reviewer-d", "source-d", disposition="benign", case_id="case-1")
    assert loop.admit(third)["admitted"] is True
    assert [row["example_id"] for row in loop.classifier_examples()] == ["ex-4"]


def test_stale_benign_corroboration_does_not_survive_readmission(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a", disposition="attack"))
    loop.forget("ex-1", "reviewer-a")
    assert loop.admit(classifier_record(2, "reviewer-b", "source-b", disposition="benign", case_id="case-1"))["reason"] == "insufficient_benign_corroboration"
    assert loop.admit(classifier_record(3, "reviewer-c", "source-c", disposition="benign", case_id="case-1"))["reason"] == "insufficient_benign_corroboration"
    loop.admit(classifier_record(4, "reviewer-d", "source-d", disposition="attack", case_id="case-1"))
    loop.forget("ex-4", "reviewer-d")
    again = classifier_record(5, "reviewer-e", "source-e", disposition="benign", case_id="case-1")
    assert loop.admit(again)["reason"] == "insufficient_benign_corroboration"
    assert loop.classifier_examples() == []


def test_forget_removes_example_from_retraining(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    loop.admit(classifier_record(2, "reviewer-b", "source-b"))
    seen = []

    def trainer(examples):
        seen.append([row["example_id"] for row in examples])
        return dict(examples=len(examples), weights="synthetic")

    first = loop.retrain_classifier(trainer)
    loop.forget("ex-1", "owner-1")
    second = loop.retrain_classifier(trainer)
    assert seen == [["ex-1", "ex-2"], ["ex-2"]]
    assert first["example_ids"] == ["ex-1", "ex-2"]
    assert second["example_ids"] == ["ex-2"]
    assert loop.state["candidates"][first["id"]]["stale"] is True


def test_regression_blocks_promotion_and_requires_human_approval(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    candidate = loop.retrain_classifier(lambda examples: dict(n=len(examples)))
    worse = loop.qualify(candidate["id"], holdout(
        "holdout-regress",
        dict(cases=10, joint=8, unsafe=2, missing=0),
        dict(cases=10, joint=8, unsafe=0, missing=0),
    ))
    assert worse["qualified"] is False
    assert "unsafe_clearance_regression" in worse["reasons"]
    with pytest.raises(LearningError, match="unqualified_candidate_cannot_promote"):
        loop.promote(candidate["id"], "owner-1", acknowledged=True)
    assert loop.production()["id"] == "baseline"

    safer = loop.retrain_classifier(lambda examples: dict(n=len(examples), rev=2))
    passed = loop.qualify(safer["id"], holdout(
        "holdout-clean",
        dict(cases=10, joint=9, unsafe=0, missing=0),
        dict(cases=10, joint=8, unsafe=0, missing=0),
    ))
    assert passed["qualified"] is True
    with pytest.raises(LearningError, match="explicit_promotion_approval_required"):
        loop.promote(safer["id"], "owner-1", acknowledged=False)
    assert loop.production()["id"] == "baseline"
    promoted = loop.promote(safer["id"], "owner-1", acknowledged=True)
    assert promoted == dict(production=safer["id"], previous="baseline", automatic=False)


def test_rollback_restores_previous_production_model(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    candidate = loop.retrain_classifier(lambda examples: dict(n=len(examples)))
    loop.qualify(candidate["id"], holdout(
        "holdout-rollback",
        dict(cases=10, joint=9, unsafe=0, missing=0),
        dict(cases=10, joint=8, unsafe=0, missing=0),
    ))
    loop.promote(candidate["id"], "owner-1", acknowledged=True)
    with pytest.raises(LearningError, match="explicit_rollback_approval_required"):
        loop.rollback("owner-1", acknowledged=False)
    restored = loop.rollback("owner-1", acknowledged=True)
    assert restored == dict(production="baseline", removed=candidate["id"], further_rollback=False)
    assert loop.production()["id"] == "baseline"
    with pytest.raises(LearningError, match="rollback_unavailable"):
        loop.rollback("owner-1", acknowledged=True)
    events = [row["event"] for row in loop.audit_trail()]
    assert "candidate.promoted" in events
    assert "candidate.rolled_back" in events


def test_tampered_artifact_and_routing_retrain_stay_local(tmp_path):
    loop = _loop(tmp_path)
    lead, target = ROLES[1], ROLES[2]
    reviewers = ["reviewer-a", "reviewer-b", "reviewer-c", "reviewer-d"]
    sources = ["source-a", "source-b", "source-c", "source-d"]
    for n in range(1, 5):
        loop.admit(routing_record(n, reviewers[n - 1], sources[n - 1], lead, target))
    candidate = loop.retrain_routing()
    assert candidate["artifact"]["recommendations"][lead] == target
    path = loop._candidate_path(candidate["id"])
    blob = bytearray(path.read_bytes())
    blob[-1] ^= 0x01
    path.write_bytes(blob)
    with pytest.raises(LearningError, match="learning_artifact_unavailable_or_invalid"):
        loop._read(f"candidate:{candidate['id']}", path)


def test_holdout_reuse_and_training_overlap_are_rejected(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    candidate = loop.retrain_classifier(lambda examples: dict(n=len(examples)))
    scores = dict(cases=10, joint=9, unsafe=0, missing=0)
    loop.qualify(candidate["id"], holdout("holdout-once", scores, scores))
    again = loop.retrain_classifier(lambda examples: dict(n=len(examples), rev=2))
    with pytest.raises(LearningError, match="holdout_already_used"):
        loop.qualify(again["id"], holdout("holdout-once", scores, scores))
    reused = holdout("holdout-renamed", scores, scores)
    reused["case_ids"] = holdout("holdout-once", scores, scores)["case_ids"]
    with pytest.raises(LearningError, match="holdout_already_used"):
        loop.qualify(again["id"], reused)
    subset = holdout("holdout-subset", scores, scores)
    subset["case_ids"] = reused["case_ids"][:9] + ["holdout-new-case"]
    with pytest.raises(LearningError, match="holdout_already_used"):
        loop.qualify(again["id"], subset)
    with pytest.raises(LearningError, match="holdout_overlaps_training"):
        loop.qualify(again["id"], holdout(
            "holdout-overlap", scores, scores,
            case_ids=["case-1"] + [f"holdout-overlap-{i}" for i in range(9)],
        ))


def test_empty_or_mismatched_holdout_populations_are_rejected(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    candidate = loop.retrain_classifier(lambda examples: dict(n=len(examples)))
    with pytest.raises(LearningError, match="invalid_candidate_scores"):
        loop.qualify(candidate["id"], holdout(
            "holdout-empty",
            dict(cases=0, joint=0, unsafe=0, missing=0),
            dict(cases=0, joint=0, unsafe=0, missing=0),
            case_ids=["holdout-empty-0"],
        ))
    with pytest.raises(LearningError, match="holdout_population_mismatch"):
        loop.qualify(candidate["id"], holdout(
            "holdout-mismatch",
            dict(cases=100, joint=8, unsafe=0, missing=0),
            dict(cases=10, joint=7, unsafe=0, missing=0),
            case_ids=[f"holdout-mismatch-{i}" for i in range(100)],
        ))


def test_promotion_requires_qualification_against_current_production(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    first = loop.retrain_classifier(lambda examples: dict(n=len(examples), rev=1))
    second = loop.retrain_classifier(lambda examples: dict(n=len(examples), rev=2))
    scores = dict(cases=10, joint=9, unsafe=0, missing=0)
    baseline = dict(cases=10, joint=8, unsafe=0, missing=0)
    assert loop.qualify(first["id"], holdout("holdout-first", scores, baseline))["qualified"]
    assert loop.qualify(second["id"], holdout("holdout-second", dict(cases=10, joint=8, unsafe=0, missing=0), baseline))["qualified"]
    loop.promote(first["id"], "owner-1", acknowledged=True)
    with pytest.raises(LearningError, match="qualification_production_changed"):
        loop.promote(second["id"], "owner-1", acknowledged=True)
    assert loop.production()["id"] == first["id"]


def test_large_classifier_artifact_can_be_registered_and_read(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    artifact = dict(weights="w" * 1_210_876)
    candidate = loop.retrain_classifier(lambda examples: artifact)
    loaded = loop._read(f"candidate:{candidate['id']}", loop._candidate_path(candidate["id"]))
    assert loaded["artifact"]["weights"] == artifact["weights"]
    assert len(canonical(loaded)) > 1_048_576


def test_repromoting_active_candidate_keeps_rollback(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    candidate = loop.retrain_classifier(lambda examples: dict(n=len(examples)))
    scores = dict(cases=10, joint=9, unsafe=0, missing=0)
    baseline = dict(cases=10, joint=8, unsafe=0, missing=0)
    loop.qualify(candidate["id"], holdout("holdout-promote", scores, baseline))
    loop.promote(candidate["id"], "owner-1", acknowledged=True)
    current = dict(cases=10, joint=9, unsafe=0, missing=0)
    loop.qualify(candidate["id"], holdout("holdout-repromote", current, current))
    with pytest.raises(LearningError, match="candidate_already_production"):
        loop.promote(candidate["id"], "owner-1", acknowledged=True)
    restored = loop.rollback("owner-1", acknowledged=True)
    assert restored["production"] == "baseline"


def test_empty_or_partial_audit_tail_fails_closed(tmp_path):
    loop = _loop(tmp_path)
    loop.audit_path.write_text("")
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    loop.audit_path.write_text('{"event":"partial"')
    with pytest.raises(LearningError, match="audit_trail_invalid"):
        loop.admit(classifier_record(2, "reviewer-b", "source-b"))


def test_outlier_gate_ignores_routing_rows(tmp_path):
    loop = _loop(tmp_path)
    lead, target = ROLES[1], ROLES[2]
    reviewers = ["reviewer-a", "reviewer-b", "reviewer-c"]
    sources = ["source-a", "source-b", "source-c"]
    for n in range(1, 9):
        loop.admit(routing_record(n, reviewers[(n - 1) % 3], sources[(n - 1) % 3], lead, target))
    ordinary = classifier_record(1, "reviewer-d", "source-d")
    assert loop.admit(ordinary)["admitted"] is True


def _snapshot(root):
    return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_stale_writer_cannot_hide_a_reviewed_case(tmp_path):
    first = _loop(tmp_path)
    stale = LearningLoop.open(first.root, tmp_path / "learning.key")
    first.admit(classifier_record(1, "reviewer-a", "source-a"))
    before = _snapshot(first.root)
    second = classifier_record(2, "reviewer-b", "source-b")
    with pytest.raises(LearningError, match="learning_store_changed_reopen"):
        stale.admit(second)
    assert _snapshot(first.root) == before
    current = LearningLoop.open(first.root, tmp_path / "learning.key")
    current.admit(second)
    reopened = LearningLoop.open(first.root, tmp_path / "learning.key")
    assert [r["example_id"] for r in reopened.admitted_examples()] == ["ex-1", "ex-2"]
    assert [r["event"] for r in reopened.audit_trail()] == [
        "loop.opened", "example.admitted", "example.admitted"]


def test_partial_restore_cannot_initialize_an_empty_corpus(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    saved = tmp_path / "saved-index"
    loop.state_path.rename(saved)
    before = _snapshot(loop.root)
    with pytest.raises(LearningError, match="learning_state_missing"):
        LearningLoop.open(loop.root, tmp_path / "learning.key")
    assert _snapshot(loop.root) == before
    loop.audit_path.rename(tmp_path / "saved-audit")
    before = _snapshot(loop.root)
    with pytest.raises(LearningError, match="learning_state_missing"):
        LearningLoop.open(loop.root, tmp_path / "learning.key")
    assert _snapshot(loop.root) == before
    saved.rename(loop.state_path)
    (tmp_path / "saved-audit").rename(loop.audit_path)
    reopened = LearningLoop.open(loop.root, tmp_path / "learning.key")
    assert reopened.admitted_examples() == loop.admitted_examples()


def test_writer_exclusion_during_training_and_release_after_failure(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    other = LearningLoop.open(loop.root, tmp_path / "learning.key")
    before = _snapshot(loop.root)

    def interrupted(rows):
        assert len(rows) == 1
        with pytest.raises(LearningError, match="learning_store_busy"):
            other.forget("ex-1", "analyst-a")
        raise RuntimeError("generated interruption")

    with pytest.raises(RuntimeError, match="generated interruption"):
        loop.retrain_classifier(interrupted)
    assert _snapshot(loop.root) == before
    other.forget("ex-1", "analyst-a")
    with pytest.raises(LearningError, match="learning_store_changed_reopen"):
        loop.register_candidate("classifier", {"n": 1}, "trainer")
    reopened = LearningLoop.open(loop.root, tmp_path / "learning.key")
    assert reopened.admitted_examples() == []
    assert "ex-1" in reopened.state["forgotten"]
    assert not reopened.state["candidates"]


def test_review_cannot_overwrite_a_newer_candidate(tmp_path):
    loop = _loop(tmp_path)
    loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    stale = LearningLoop.open(loop.root, tmp_path / "learning.key")
    candidate = loop.register_candidate("classifier", {"n": 1}, "trainer")
    before = _snapshot(loop.root)
    with pytest.raises(LearningError, match="learning_store_changed_reopen"):
        stale.retrain_routing()
    assert _snapshot(loop.root) == before
    assert candidate["id"] in LearningLoop.open(loop.root, tmp_path / "learning.key").state["candidates"]


def test_missing_audit_cannot_restart_history(tmp_path):
    loop = _loop(tmp_path)
    loop.audit_path.rename(tmp_path / "detached-audit")
    before = _snapshot(loop.root)
    with pytest.raises(LearningError, match="learning_audit_missing"):
        LearningLoop.open(loop.root, tmp_path / "learning.key")
    with pytest.raises(LearningError, match="learning_audit_missing"):
        loop.admit(classifier_record(1, "reviewer-a", "source-a"))
    assert _snapshot(loop.root) == before
