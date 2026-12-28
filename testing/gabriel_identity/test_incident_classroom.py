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
