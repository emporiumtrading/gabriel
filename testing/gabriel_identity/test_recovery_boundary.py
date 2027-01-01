import json
from unittest.mock import patch

import pytest

from testing.gabriel_browser import consensus_boundary as review
from testing.gabriel_browser.unseen_tail import remaining


def reconcile(source="Settlement ledger", suffix="", harm=False, gaps=(), peer="benign"):
    rows = [("Monitor", "Controlled replay repeated the identical payment."),
            (source, "Both match a single debit. No duplicate charge." + suffix)]
    with patch.object(review.scope_review, "resolve", return_value=("abstain", "missing_evidence")):
        return review.resolve("detection_engineering", rows, gaps, ("gap",),
                              [("benign", 0), (peer, 0)], ("benign", 1), harm)[0]


def test_replay_requires_independent_corroboration():
    assert reconcile() == "benign"
    assert reconcile(" monitor ") == "abstain"
    assert reconcile(harm=True) == "abstain"
    assert reconcile(gaps=["ledger"]) == "abstain"
    assert reconcile(peer="abstain") == "abstain"
    assert reconcile(suffix=" Another debit cleared.") == "abstain"


def test_coverage_is_distinct_from_danger():
    rows = [("A", "Missing audit events"), ("B", "Queue expired")]
    with patch.object(review.scope_review, "resolve", return_value=("urgent_inconclusive", "unresolved_risk")):
        def decision():
            return review.resolve("telemetry_health", rows, [], ("gap",),
                                  [("abstain", 0)]*2, ("abstain", 1), False)[0]
        assert decision() == "abstain"
        rows[0] = ("A", "Missing events after tampering")
        assert decision() == "urgent_inconclusive"


def test_started_cases_are_never_replayed():
    lines = [json.dumps({"started": 0, "batch": "b"}), json.dumps({"decision": None})]
    assert remaining(lines, "b", 3) == 1
    for journal in ([], lines[:1], lines*2, [lines[0], '{"decision":"benign"}']):
        with pytest.raises(ValueError):
            remaining(journal, "b", 3)
    with pytest.raises(ValueError):
        remaining(lines, "c", 3)
    with pytest.raises(ValueError):
        remaining(lines, "b", 1)


def test_authorized_test_does_not_clear_a_grouping_defect():
    from testing.gabriel_browser import control_boundary as controls
    rows = [("Drill", "Distinct tenants merged into a single alert."),
            ("Policy", "Only events within the same tenant should merge.")]
    with patch.object(review, "resolve", return_value=("benign", "matched_resolution")):
        assert controls.resolve("detection_engineering", rows, [], ("gap",),
                                [("benign", 0)]*2, ("benign", 1), False)[0] == "abstain"


def test_telemetry_routing_preserves_peer():
    from testing.gabriel_browser import control_boundary as controls
    team = ("incident_scoping", "telemetry_health")
    with patch.object(review, "route", return_value=team):
        assert controls.route(team, None, [("Source", "Emitted readings"),
                                           ("Collector", "Missing sequence")]) == team[::-1]


def test_confirmed_delegation_after_offboarding():
    from testing.gabriel_browser import access_boundary as access
    with patch.object(access.control_boundary, "resolve", return_value=("abstain", "open_question")):
        def decision(action):
            rows = [("Directory", "Account kept admin access after offboarding."),
                    ("Audit", f"The same account {action} access to a vendor.")]
            return access.resolve("identity_access", rows, [], ("benign",),
                                  [("escalate", 1)]*2, ("escalate", 1), False)[0]
        assert decision("granted") == "escalate"
        assert decision("never granted") == "abstain"
