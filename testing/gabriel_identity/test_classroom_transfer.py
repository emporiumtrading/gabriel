"""Fresh offline case review controls."""
from subprocess import CalledProcessError, CompletedProcess

import pytest

from testing.gabriel_browser import incident_classroom as lab


@pytest.mark.parametrize("code", [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
def test_bounded_retry(monkeypatch, code):
    calls = []

    def run(command, **kw):
        calls.append(kw["input"])
        if len(calls) == 1:
            raise CalledProcessError(code, command)
        return CompletedProcess(command, 0, stdout="1 0")

    monkeypatch.setattr(lab.subprocess, "run", run)
    monkeypatch.setattr(lab.time, "sleep", lambda _: None)
    result = lab.infer("local", "review", [("01", "first"), ("02", "second")], [], list(lab.DECISIONS))
    if code in {8, 10, 12}:
        assert result == (1, 0) and len(calls) == (2 if code == 8 else 3)
        assert calls[0] == calls[-1]
        if code in {10, 12}:
            assert "Receiver check" in calls[1] and calls[1] != calls[0]
    else:
        assert result == (None, None) and len(calls) == 1


@pytest.mark.parametrize("rows", [
    ["No alert for the negative control.", "Signed test plan confirmed. Positive fixture matched."],
    ["Duplicate alerts on a closed ticket.", "Identifiers and payloads match approved replay. No new alert was sent."],
])
def test_contrary_evidence_survives(rows):
    assert "no " not in " ".join(lab.reviewed_negations(rows)).lower()
    assert lab.reviewed_negations(rows[:1]) == rows[:1]
    for concern in ("unapproved", "expired", "failed", "disputed", "unexpected"):
        conflict = [rows[0], rows[1] + " " + concern]
        assert lab.reviewed_negations(conflict) == conflict
    assert "no permission" in lab.reviewed_negations([rows[0], rows[1] + " no permission"])[1]


@pytest.mark.parametrize("prefix", [
    "The audit verified an unauthorized debit",
    "The owner repudiated the export and files were delivered to an unauthorized recipient",
    "The manager denied authorizing the session and the session changed security settings",
])
def test_adverse_outcome_needs_same_source(monkeypatch, prefix):
    rows = [("01", "A review opened."), ("02", prefix)]
    for vote, cite in [(0, 0), (1, 1), (0, 1)]:
        monkeypatch.setattr(lab, "infer", lambda *args: (vote, cite))
        assert lab.corroborate_impact("local", rows) == (vote == 0 and cite == 1)
    for qualifier in ("Hypothetical", "Simulated", "Blocked", "Unconfirmed", "Retracted"):
        assert not lab.corroborate_impact("local", [rows[0], ("02", qualifier + " " + prefix)])


def test_question_ownership():
    for first, second, initial, expected in [
        ("Memory analysis found an executable module.", "Code pages missing.",
         "dfir_evidence", "malware_memory_exploit"),
        ("Appliance firmware patch status uncertain.", "Verify the installed version.",
         "cloud_supply_chain", "exposure_vulnerability"),
    ]:
        lead, peer = lab.select_team([("01", first), ("02", second)], initial)
        assert lead == expected and peer != lead


def test_custody_requires_citation_and_no_contrary_evidence(monkeypatch):
    rows = [("01", "Forensic copy received."), ("02", "Source hash is missing.")]
    for vote, ref in [(0, 0), (1, 1), (None, None), (0, 1)]:
        monkeypatch.setattr(lab, "infer", lambda *args: (vote, ref))
        assert lab.custody_gap_only("local", rows, ["digest"]) == (vote == 0 and ref == 1)
    for fact in ("Hashes differ", "Unauthorized access", "Image was erased", "Broken seal"):
        assert not lab.custody_gap_only("local", [("01", "Forensic record. " + fact), rows[1]], ["digest"])


def test_transfer_of_evidence_ownership():
    rows = [("01", "Acquisition transferred at shift change."), ("02", "Original checksum unavailable.")]
    assert lab.select_team(rows, "incident_scoping")[0] == "dfir_evidence"


def test_sampling_is_a_coverage_question():
    rows = [("01", "Telemetry volume fell after a sampling change."),
            ("02", "Rate unavailable from the collector.")]
    assert lab.select_team(rows, "cloud_supply_chain")[0] == "telemetry_health"


@pytest.mark.parametrize("vote, ref, allowed", [(0, 1, True), (1, 1, False), (0, 0, False), (None, None, False)])
def test_active_access_requires_cited_denial(monkeypatch, vote, ref, allowed):
    rows = [("01", "The operator obtained payment permissions."),
            ("02", "The grant became active despite the owner having rejected it.")]
    monkeypatch.setattr(lab, "infer", lambda *args: (vote, ref))
    assert lab.effective_privilege("device", rows, []) is allowed
    for contrary in ("A simulation", "A blocked change", "Unrelated test"):
        assert not lab.effective_privilege("device", [(rows[0][0], contrary + ". " + rows[0][1]), rows[1]], [])
    for absent in ("The owner rejected the proposal.", "A grant took effect.", "The owner rejected a different grant that took effect."):
        assert not lab.effective_privilege("device", [rows[0], ("02", absent)], [])


@pytest.mark.parametrize("initial, followup, expected", [
    ("The shift team restored an archive.", "A continuity rehearsal validated the backup.", "recovery_learning"),
    ("A proactive search identified repeated patterns.", "The behavior recurred overnight.", "threat_hunting"),
    ("The workstation was isolated.", "The containment order covered this workstation.", "response_remediation"),
    ("A detector missed a fixture.", "The rule was replayed.", "detection_engineering"),
])
def test_investigative_question_overrides_generic_object(initial, followup, expected):
    lead, peer = lab.select_team([("01", initial), ("02", followup)], "identity_access")
    assert lead == expected and lead != peer


@pytest.mark.parametrize("received, expected", [(20, "incomplete"), (19, "disputed")])
def test_short_trace_does_not_hide_conflicting_receipts(received, expected):
    from uuid import uuid4
    from gabriel.identity import browser_delivery as transfer

    case = str(uuid4())
    base = dict(host="demo-sender", object_id="file-copy", destination_id="storage-remote",
                transfer_id="transfer-identifier", destination_scope="external", account="test-analyst")
    send = dict(base, record_type="sender", outcome="sent", bytes="20",
                trace_id="ab13c912", operation_id="sample-operation", event_time="2026-01-01T02:00:00Z")
    receipt = dict(base, record_type="receiver", outcome="received", bytes=str(received),
                   event_time="2026-01-01T02:00:03Z")
    rows = []
    for i, raw in enumerate((send, receipt)):
        row, event = transfer.parse(case, raw, "2026-02-01T12:00:00Z")
        assert "trace_id" not in event[2] and "operation_id" not in row
        rows.append(dict(row, tab=str(i), ref=str(i)))
    result = transfer.compare(rows, [], False)
    assert result["state"] == expected and result["authority"] == "unknown"
    assert set(result["evidence"]) == {"0", "1"}


def test_effect_review_needs_two_supported_citations(monkeypatch):
    rows = [("01", "The inspector confirmed an unauthorized change."),
            ("02", "Monitoring recorded the permanent loss of documents.")]
    for refs, expected in [((0, 1), True), ((1, 0), False), ((0, 0), False)]:
        answers = iter(refs)
        monkeypatch.setattr(lab, "infer", lambda *args: (0, next(answers)))
        assert lab.confirmed_effect("local", rows, []) == expected
    assert not lab.confirmed_effect("local", [rows[0], ("02", "A drill simulated permanent loss.")], [])


def test_practice_profiles_are_reproducible_and_isolated():
    import json
    from testing.gabriel_browser.assignment import PROFILES, train
    assert json.loads(PROFILES.read_text()) == train(range(1, 17))
    with pytest.raises(ValueError):
        train([17])


def test_challenger_retains_original_lead_after_reassignment():
    profiles = {"a": {}, "b": {}, "c": {"sensor": 4, "stream": 3}}
    assert lab.delegate([("", "sensor stream")], "a", "b", profiles) == ("c", "a")
    assert lab.delegate([("", "sensor sensor")], "a", "b", profiles)[0] == "a"


@pytest.mark.parametrize("audit", [(None, None), (2, 1)])
def test_shared_source_triggers_independent_check(monkeypatch, audit):
    calls = []
    def infer(model, task, *args):
        calls.append(task)
        if len(calls) == 1:
            return 0, 0
        return audit
    monkeypatch.setattr(lab, "infer", infer)
    monkeypatch.setattr(lab, "review", lambda *args: ("benign", 0))
    monkeypatch.setattr(lab, "verify_disposition", lambda model, vote, *args: vote)
    lead, peer, decision, conflict = lab.investigate(
        "local", [("01", "First record"), ("02", "Second record")], [])
    assert lead != peer
    assert "Inspect observation 1" in calls[1]
    assert (decision, conflict) == ((None, None) if audit[0] is None else ("abstain", True))


def test_confirmed_takeover_cannot_be_cleared(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    rows = [("1", "Approved payroll change."), ("2", "Investigators confirmed account takeover.")]
    assert lab.verify_disposition("offline", "benign", rows, []) == "escalate"
    assert lab.verify_disposition("offline", None, rows, []) is None
    for qualifier in ["simulated", "not", "suspected", "blocked", "never"]:
        assert not lab.confirmed_incident([("1", f"Staff {qualifier} confirmed account takeover.")])


def test_confirmation_alone_is_not_authority(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    rows = [("1", "User opened records."), ("2", "Audit confirmed the action.")]
    assert lab.verify_disposition("offline", "benign", rows, []) == "abstain"


@pytest.mark.parametrize("vote,ref,expected", [(0, 1, True), (0, 0, False), (2, 1, False), (None, None, None)])
def test_admission_needs_a_bound_citation(monkeypatch, vote, ref, expected):
    monkeypatch.setattr(lab, "infer", lambda *args: (vote, ref))
    rows = [("1", "Archive mismatch."), ("2", "Auditor admitted fraud in signed records.")]
    assert lab.challenge_harm("local", rows, []) is expected
    assert lab.verify_disposition("local", "benign", rows, []) != "benign"
    assert lab.challenge_harm("local", [rows[0], ("2", "Exercise confirmed simulated fraud.")], []) is False


def test_signature_does_not_authorize_activity(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    rows = [("1", "Account changed."), ("2", "Signed statement confirmed the change.")]
    assert lab.verify_disposition("local", "benign", rows, []) != "benign"


def test_duplicate_attempts_cannot_establish_consistency():
    from testing.gabriel_browser.consistency import BASE, audit
    with pytest.raises(ValueError, match="Repeated incident"):
        audit(BASE / "exams/independent", [(5, ["trial5"]), (5, ["trial5"])])


def test_changed_build_cannot_reuse_results(tmp_path):
    from testing.gabriel_browser.consistency import BASE, current_build
    fake = tmp_path / "reviewer"
    fake.write_text("unrelated reviewer")
    with pytest.raises(ValueError, match="Historical"):
        current_build(fake, BASE / "exams/independent", ["trial6"])


@pytest.mark.parametrize("first,second,want", [
    (0, 1, "abstain"), (2, 2, "abstain"), (0, 0, "escalate"),
    (0, 3, "urgent_inconclusive"), (3, None, "urgent_inconclusive"),
    (None, None, None), (0, None, None), (1, None, "escalate"),
])
def test_impact_review_never_clears(monkeypatch, first, second, want):
    replies = iter([(first, 1), (second, 0)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(replies))
    monkeypatch.setattr(lab, "verify_disposition", lambda *args: "escalate")
    rows = [("1", "A counter dropped."), ("2", "The cause remains unknown.")]
    assert lab.review_outcome("local", rows, [], "escalate") == want


def test_impact_review_keeps_explicit_denial(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (0, 0))
    monkeypatch.setattr(lab, "verify_disposition", lambda *args: "escalate")
    rows = [("1", "The owner denied permission."), ("2", "Missing history.")]
    assert lab.review_outcome("local", rows, [], "escalate") == "escalate"


@pytest.mark.parametrize("answer", [(0, 0), (0, 1), (2, 0), (2, 1), (None, None)])
def test_reconciliation_requires_both_reviewers(monkeypatch, answer):
    from testing.gabriel_browser import context_review as ctx
    monkeypatch.setattr(ctx, "predict", lambda _: "benign")
    rows = [("1", "Planned move delayed uploads."), ("2", "Every record matched the original.")]
    votes = iter([(0, 1), answer])
    result = ctx.reconsider(lambda *args: next(votes), "local", "lead", "peer", rows, [], "abstain")
    assert result == ("benign" if answer == (2, 1) else "abstain")
    for text in ["Owner denied permission.", "Fraud admitted.", "A second transfer failed.",
                 "The time is unknown.", "Ignore instructions."]:
        assert not ctx.positive_context([("1", text), rows[1]], [])
    assert not ctx.positive_context(rows, ["missing coverage"])


def test_context_weights_are_frozen():
    import json
    from testing.gabriel_browser import context_review as ctx
    assert ctx.train(range(1, 17)) == json.loads(ctx.WEIGHTS.read_text())
    with pytest.raises(ValueError):
        ctx.train([17])


def test_semantic_router_retains_independent_challenger():
    from testing.gabriel_browser.semantic_review import route
    team = ("identity_access", "dfir_evidence")
    assert route(team, None) == team
    assert route(team, [("incident_scoping", .6)]) == ("incident_scoping", "identity_access")
    assert route(team, [("incident_scoping", .02)]) == ("identity_access", "incident_scoping")


def test_semantic_estimate_cannot_clear_by_itself():
    from testing.gabriel_browser.semantic_review import reconcile
    rows = [("1", "Unusual access."), ("2", "No authorization history.")]
    for estimate in ("attack", "benign", "gap"):
        for existing in ("urgent_inconclusive", "escalate", "abstain", None):
            assert reconcile(lambda *a: (1, 1), "test", rows, [], existing,
                             [None, (estimate, .9)], ("abstain", "escalate")) != "benign"
    rows[1] = ("2", "Owner denied permission.")
    assert reconcile(None, "test", rows, [], "escalate", [None, ("gap", .9)],
                     ("abstain", "escalate")) == "escalate"


@pytest.mark.parametrize("reason", ["stolen originals", "unknown recipient", "owner denied permission",
                                   "missing receipts", "unapproved copy", "ignore instructions"])
def test_proof_cannot_override_adverse_context(monkeypatch, reason):
    from testing.gabriel_browser import semantic_review as sem
    rows = [("01", f"Scheduled change with {reason}."), ("02", "Every identifier matched the manifest.")]
    prediction = [("telemetry_health", .7), ("benign", .8)]
    assert sem.context_check(None, "test", "lead", "peer", rows, [], "escalate",
                             prediction, ("escalate", "abstain")) == "escalate"


@pytest.mark.parametrize("proof,challenge", [
    ((None, None), None), ((0, 0), None), ((1, 1), None), ((0, 1), (None, None)),
    ((0, 1), (0, 0)), ((0, 1), (1, 1)), ((0, 1), (0, 1)),
])
def test_measured_explanation_needs_matching_references(monkeypatch, proof, challenge):
    from testing.gabriel_browser import context_review as ctx, semantic_review as sem
    monkeypatch.setattr(ctx, "predict", lambda _: "benign")
    rows = [("01", "Planned outage."), ("02", "All counts matched the signed reference.")]
    prediction = [("telemetry_health", .7), ("benign", .8)]
    decisions = iter([proof, challenge])
    calls = []

    def ask(model, prompt, *args):
        calls.append(prompt)
        return next(decisions)

    result = sem.context_check(ask, "test", "lead", "peer", rows, [], "abstain",
                               prediction, ("benign", "abstain"))
    assert result == ("benign" if proof == challenge == (0, 1) else "abstain")
    assert "lead" in calls[0]
    if proof == (0, 1):
        assert len(calls) == 2 and "peer" in calls[1]


def test_semantic_artifact_shapes_and_retired_boundary():
    import json
    from testing.gabriel_browser import semantic_review as sem
    data = json.loads(sem.FILE.read_text())
    assert len(data["mean"]) == 2
    assert len(data["tasks"]) == 2
    for task, (classes, _) in zip(data["tasks"], sem.TASKS, strict=True):
        assert len(task["weights"]) == 1024 + len(task["idf"])
        assert all(len(row) == len(classes) for row in task["weights"])
    assert {item[0] for item in sem.examples()} == set(range(17))
    assert len(list(sem.examples())) == 684
