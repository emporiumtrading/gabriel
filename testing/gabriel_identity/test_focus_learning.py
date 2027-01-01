"""Practice and anti-leakage checks independent of the native inference engine."""
from collections import Counter
import pytest

from testing.gabriel_browser.focus_lessons import (
    CHECKS, LESSONS, authors, counterexamples, explicit_harm, focus, proof_pair,
)
from testing.gabriel_browser.semantic_review import examples


def test_balanced_contrasts():
    rows = list(counterexamples())
    assert len(rows) == 60
    assert Counter((r, k) for _, _, r, k in rows) == {
        (r, k): len(LESSONS[r]) for r in CHECKS for k in ("attack", "gap", "benign")
    }
    assert set(Counter(obs[0][1] for _, obs, _, _ in rows).values()) == {3}
    assert len(set(obs[1][1] for _, obs, _, _ in rows)) == 60
    assert len(list(examples())) == 624 + 60


@pytest.mark.parametrize("wave", [0, -1, 17, 18, 19])
def test_future_and_blind_rounds_excluded(wave):
    with pytest.raises(ValueError):
        authors(wave)


@pytest.mark.parametrize("_,rows,role,label", list(counterexamples()))
def test_weak_or_harmful_record_cannot_trigger_positive_exception(_, rows, role, label):
    if label != "benign":
        assert not proof_pair(role, rows, [])
    else:
        assert not explicit_harm(rows)
    assert not proof_pair(role, rows, ["unresolved scope"])


@pytest.mark.parametrize("role,first,second", [
    ("identity_access", "A relief worker used an editing role.", "Signed shift grant expired automatically."),
    ("telemetry_health", "The relay queued events.", "All arrived after the planned restart."),
    ("detection_engineering", "The rule missed an expected hit.", "The corrected fixture matched the baseline."),
])
def test_scoped_proof_is_reviewable(role, first, second):
    rows = [("1", first), ("2", second)]
    assert focus(rows) == role
    assert proof_pair(role, rows, [])
    for extra in (" Unapproved.", " Pending.", " Unauthorized access.", " Missing samples."):
        assert not proof_pair(role, [rows[0], ("2", second + extra)], [])


@pytest.mark.parametrize("qualifier", ["alleged", "simulated", "unconfirmed", "possible", "prevented"])
def test_uncertain_interference_is_not_confirmed(qualifier):
    line = "A trespasser unplugged the recorder."
    assert explicit_harm([("1", line)])
    assert not explicit_harm([("1", qualifier + " incident. " + line)])


@pytest.mark.parametrize("event", [
    "The technician deliberately disconnected the approved maintenance relay.",
    "The technician deliberately disconnected the relay.",
    "An insider replaced a cable during scheduled maintenance.",
    "A trespasser was spotted. A technician disconnected the old relay.",
    "The operator blocked an intruder who attempted to disconnect the relay.",
    "The technician disconnected an unused feed to hide the old dashboard.",
])
def test_deliberate_work_does_not_alone_establish_malicious_intent(event):
    assert not explicit_harm([("1", event)])


@pytest.mark.parametrize("event", [
    "A trespasser deliberately unplugged the recorder.",
    "An attacker disabled the audit switch.",
    "The operator replaced a file to conceal theft.",
    "The clerk deleted the approval trail without permission.",
])
def test_completed_wrongdoing_remains_actionable(event):
    assert explicit_harm([("1", event)])


def test_reinstatement_requires_scope_and_independent_validation():
    complete = "Signed reinstatement covers these roles. Owner confirmed login with a registered token."
    variants = [complete, complete.replace("registered", "new"), complete.replace("these roles", "another team")]
    for index, statement in enumerate(variants):
        rows = [("1", "Privileges restored."), ("2", statement)]
        assert proof_pair("identity_access", rows, []) == (index == 0)


def test_uncovered_rule_case_blocks_clearance():
    from testing.gabriel_browser.semantic_review import context_check
    obs = [("1", "A rule fired at the boundary."), ("2", "The test set omits that case.")]
    prediction = [("detection_engineering", .9), ("benign", .9)]
    for decision in ("benign", "escalate", None):
        got = context_check(None, "offline", "detection_engineering", "alert_triage", obs,
                            [], decision, prediction, ("benign", "benign"))
        assert got == ("abstain" if decision == "benign" else decision)


def test_access_misuse_requires_both_repudiation_and_attribution():
    from testing.gabriel_browser.focus_lessons import access_finding
    first = ("1", "A former employee's account started a new session.")
    for follow, expected in [
        ("Owner denied the login.", None),
        ("Owner denied the login. Attribution to an attacker is not confirmed.", None),
        ("Owner denied the login. Evidence traced the session to an intruder.", "escalate"),
        ("Extension approval missing on a shared console.", "abstain"),
        ("Approval missing. An intruder accessed the shared console.", None),
    ]:
        assert access_finding([first, ("2", follow)]) == expected


@pytest.mark.parametrize("end", [
    "The temporary grant expired on schedule. The next account request was denied.",
    "The user received only the agreed rights and lost them when the shift ended.",
])
def test_expiry_is_not_owner_denial(end):
    from testing.gabriel_browser.focus_lessons import enforced_access
    start = ("1", "The manager approved access until noon.")
    rows = [start, ("2", end)]
    assert enforced_access(rows, [])
    assert not enforced_access(rows, ["unknown principal"])
    for exception in [" User denied the login.", " Extra rights remained.", " Owner disputed it.",
                      " Actual time unknown.", " Access continued."]:
        assert not enforced_access([start, ("2", end + exception)], [])


def test_observed_rule_change_needs_matching_admission():
    from testing.gabriel_browser.focus_lessons import admitted_interference
    start = ("1", "An employee changed the rule to skip the holiday window.")
    statement = "The employee admitted the unauthorized change to hide duplicate payments."
    assert admitted_interference([start, ("2", statement)])
    assert not admitted_interference([start, ("2", statement.replace("the unauthorized", "an unrelated unauthorized"))])


@pytest.mark.parametrize("reply", [(0, 1), (0, 0), (1, 1), (None, None)])
def test_reviewer_can_veto_expiry_clearance(reply):
    from testing.gabriel_browser.semantic_review import context_check
    rows = [("1", "The owner approved access until noon."),
            ("2", "The grant expired on schedule. The next request was denied.")]
    replies = iter([(0, 1), reply])
    result = context_check(lambda *args: next(replies), "local", "identity_access", "alert_triage",
                           rows, [], "abstain", [("identity_access", .8), ("benign", .9)],
                           ("benign", "abstain"))
    assert result == ("benign" if reply == (0, 1) else "abstain")
