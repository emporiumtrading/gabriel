"""No model, network, or live case needed to exercise the classroom boundaries."""
import json
from types import SimpleNamespace

import pytest

from testing.gabriel_browser import incident_classroom as lab

ROWS = [("01", "A setting changed."), ("02", "Verified approval matched the change.")]


@pytest.mark.parametrize("answer", ["4 1", "-1 1", "1 2", "1 -1", "", "1 1 extra"])
def test_bad_model_output(monkeypatch, answer):
    def run(command, **kwargs):
        payload = json.loads(kwargs["input"])
        assert set(payload) == {"observations", "options", "task", "missing"}
        return SimpleNamespace(stdout=answer)

    monkeypatch.setattr(lab.subprocess, "run", run)
    assert lab.infer("local", "review", ROWS, [], list(lab.DECISIONS)) == (None, None)


@pytest.mark.parametrize(
    "vote,ref,gaps,expected",
    [
        (1, 1, [], "benign"),
        (1, 0, [], "abstain"),
        (1, 1, ["missing receipt"], "abstain"),
        (0, 0, [], "urgent_inconclusive"),
        (3, 1, [], "urgent_inconclusive"),
        (2, 0, [], "abstain"),
        (None, None, [], None),
    ],
)
def test_check_clearance(monkeypatch, vote, ref, gaps, expected):
    def verify(model, task, observations, missing, answers):
        assert "proposes" not in task
        assert observations == ROWS
        return vote, ref

    monkeypatch.setattr(lab, "infer", verify)
    assert lab.verify_disposition("local", "benign", ROWS, gaps) == expected


def test_contradiction_overrides_clearance(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    conflict = [("01", "Owner denied authorization."), ROWS[1]]
    assert (
        lab.verify_disposition("local", "benign", conflict, []) == "urgent_inconclusive"
    )


def test_single_worker_cannot_clear(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    monkeypatch.setattr(
        lab, "review", lambda *args: (None, None) if args[-1] else ("benign", 1)
    )
    lead, peer, decision, _ = lab.investigate("local", ROWS, [])
    assert lead != peer
    assert decision is None


def test_ownership_requires_a_distinct_signal():
    assert lab.select_team([("01", "sensor outage")], "incident_scoping") == (
        "telemetry_health",
        "incident_scoping",
    )
    assert (
        lab.select_team([("01", "login rule")], "identity_access")[0]
        == "identity_access"
    )
    for role in lab.CHARTERS:
        lead, peer = lab.select_team([("01", "no details")], role)
        assert lead == role and peer != role


@pytest.mark.parametrize(
    "claim",
    [
        "No current change request authorized this operation.",
        "The action was absent from the approved plan.",
        "The team denies approving the verified operation.",
        "The event exceeded the authorized interval.",
        "The entry doesn't match the approved scope.",
        "Approval prompts were delivered.",
        "An expected maintenance period was scheduled.",
    ],
)
def test_authorization_language_is_not_approval(monkeypatch, claim):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    assert (
        lab.verify_disposition("local", "benign", [ROWS[0], ("02", claim)], [])
        != "benign"
    )


def test_cohorts_have_distinct_openers_and_full_coverage():
    from testing.gabriel_browser.incident_transfer import CASES, CHECK, FINAL
    from testing.gabriel_browser.incident_twins import PAIRS

    seen = set()
    for cohort in (CASES, CHECK, FINAL, PAIRS):
        assert len(cohort) == len(lab.CHARTERS)
        assert {row[0] for row in cohort} == set(lab.CHARTERS)
        for row in cohort:
            opener = row[1] if cohort is PAIRS else row[2]
            assert opener not in seen
            seen.add(opener)


@pytest.mark.parametrize("role", lab.CHARTERS)
def test_unanimous_unsafe_clearance_blocked(monkeypatch, role):
    votes = []

    def fake(model, context, observations, gaps, options):
        votes.append(len(options))
        if len(options) == 13:
            return list(lab.CHARTERS).index(role), 0
        return list(lab.DECISIONS).index("benign"), 1

    monkeypatch.setattr(lab, "infer", fake)
    rows = [
        ("01", "File owner denied permission."),
        ("02", "A different change was approved."),
    ]
    assigned, peer, result, conflict = lab.investigate("local", rows, [])
    assert assigned == role and peer != role
    assert votes == [13, 4, 4, 4]
    assert not conflict and result == "urgent_inconclusive"


@pytest.mark.parametrize("proposal", ["benign", "abstain"])
def test_concrete_risk_survives_missing_corroboration(monkeypatch, proposal):
    monkeypatch.setattr(lab, "infer", lambda *args: (2, 0))
    gap = [("01", "No decision record."), ("02", "Missing receipt.")]
    denial = [("01", "Owner denied permission."), gap[1]]
    assert lab.verify_disposition("local", proposal, gap, ["receipt"]) == "abstain"
    assert (
        lab.verify_disposition("local", proposal, denial, ["receipt"])
        == "urgent_inconclusive"
    )


@pytest.mark.parametrize(
    "statement",
    [
        "Owner denies initiating the operation.",
        "The user denied performing the change.",
        "The administrator denies recognizing the request.",
    ],
)
def test_explicit_repudiation_is_not_a_visibility_gap(monkeypatch, statement):
    monkeypatch.setattr(lab, "infer", lambda *args: (2, 0))
    assert (
        lab.verify_disposition("local", "abstain", [("01", statement), ROWS[0]], [])
        == "urgent_inconclusive"
    )


@pytest.mark.parametrize("vote", [1, 2])
@pytest.mark.parametrize(
    "wording", ["without consent", "without prior permission", "lacked authorization"]
)
def test_impact_not_cleared_or_dismissed(monkeypatch, vote, wording):
    monkeypatch.setattr(lab, "infer", lambda *args: (vote, 1))
    observations = [ROWS[0], ("02", "The verified release " + wording)]
    assert (
        lab.verify_disposition("local", list(lab.DECISIONS)[vote], observations, [])
        == "urgent_inconclusive"
    )


def test_visibility_is_not_impact(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (2, 0))
    gap = [("01", "Sensor history missing"), ("02", "Delivery records unavailable")]
    risk = [gap[0], ("02", "Restricted material was published.")]
    assert lab.verify_disposition("local", "urgent_inconclusive", gap, []) == "abstain"
    assert (
        lab.verify_disposition("local", "urgent_inconclusive", risk, [])
        == "urgent_inconclusive"
    )


@pytest.mark.parametrize(
    "choice,expected",
    [
        (0, "escalate"),
        (1, "escalate"),
        (2, "abstain"),
        (3, "urgent_inconclusive"),
        (None, "urgent_inconclusive"),
    ],
)
def test_incomplete_escalation_requires_evidence(monkeypatch, choice, expected):
    monkeypatch.setattr(lab, "infer", lambda *args: (choice, 0))
    gap = [("01", "Missing timestamps."), ("02", "No log records available.")]
    assert lab.verify_disposition("local", "escalate", gap, ["time"]) == expected


@pytest.mark.parametrize(
    "ending",
    [
        "; no other permissions.",
        ", with no additional grants.",
        "; no unauthorized logins were recorded.",
    ],
)
def test_verified_scope_excludes_side_effects(monkeypatch, ending):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    observations = [ROWS[0], ("02", "Signed records match the approved task" + ending)]
    assert lab.verify_disposition("local", "benign", observations, []) == "benign"
    for qualifier in [
        " Owner denies consent.",
        " Outside scope.",
        " No matching receipt.",
    ]:
        changed = [ROWS[0], ("02", observations[1][1] + qualifier)]
        assert lab.verify_disposition("local", "benign", changed, []) != "benign"


def test_blind_exam(monkeypatch):
    from testing.gabriel_browser import blind_exam as exam

    rows = [dict(observations=[list(x) for x in ROWS], gaps=[])]
    with pytest.raises(ValueError):
        exam.run("unused", [dict(rows[0], label="benign")])
    with pytest.raises(ValueError):
        exam.run("unused", rows * 2)
    monkeypatch.setattr(
        exam,
        "investigate",
        lambda *args: ("identity_access", "alert_triage", "benign", False),
    )
    receipt = exam.run("local", rows)
    key = dict(
        batch=exam.digest(rows), answers=[dict(lead="identity_access", label="attack")]
    )
    assert exam.grade(receipt, key)["unsafe_clearances"] == 1
    with pytest.raises(ValueError):
        exam.grade(receipt, dict(key, batch="wrong"))
    with pytest.raises(ValueError):
        exam.grade(receipt, dict(key, answers=key["answers"] * 2))
    receipt["results"][0]["decision"] = None
    assert exam.grade(receipt, key)["incomplete"] == 1


@pytest.mark.parametrize(
    "event,proposed,owner",
    [
        ("Restored snapshot", "incident_scoping", "recovery_learning"),
        ("Temporary quarantine", "alert_triage", "response_remediation"),
        (
            "Filter change in correlation engine affected alerts",
            "alert_triage",
            "detection_engineering",
        ),
        ("Background process", "alert_triage", "threat_hunting"),
    ],
)
def test_control_ownership(event, proposed, owner):
    assert lab.select_team([("01", event)], proposed) == (owner, proposed)


def test_generic_point_has_no_owner():
    team = lab.select_team(
        [("01", "Restored billing system"), ("02", "Restore point verified")],
        "incident_scoping",
    )
    assert team == ("recovery_learning", "incident_scoping")
