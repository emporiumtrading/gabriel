"""Ownership and local queue boundaries for evidence-driven navigation."""
from itertools import combinations
import pytest

from gabriel.identity import hermes_dispatch as dispatch
from gabriel.identity.catalog_skills import SKILLS
from testing.gabriel_browser.skill_routing import exercise, exercises, fixture


def test_registered_owner_and_memory_across_all_roles(monkeypatch):
    assert dispatch.catalog_checks() == SKILLS

    def unexpected(*args):
        pytest.fail("A unique owner should not need a model vote")

    monkeypatch.setattr(dispatch, "request", unexpected)
    for row in exercises():
        result = exercise(row)
        assert result["basis"] == "registered owner"
        assert result["first"] == result["lead"] == row["role"]


def test_competing_table_checks_filter_routes_and_use_model_selection(monkeypatch):
    calls = []

    def choose(root, packet, cancelled):
        options = dispatch.validated(packet)["options"]
        assert len(options) == 2
        calls.append(options[-1])
        return options[-1]

    monkeypatch.setattr(dispatch, "request", choose)
    for pair in combinations(exercises(), 2):
        result = exercise(*pair)
        assert result["first"] == result["lead"]
        if result["basis"] == "local model priority":
            assert result["lead"] == calls[-1]
        else:
            assert result["basis"] == "sole reporting specialist"
    assert 0 < len(calls) < 78


def test_only_current_issue_crosses_the_queue(monkeypatch):
    def choose(root, packet, cancelled):
        pytest.fail("Only one check reported an issue")

    monkeypatch.setattr(dispatch, "request", choose)
    rows = {r["role"]: r for r in exercises()}
    rule = rows["detection_engineering"]
    result = exercise(rows["telemetry_health"], dict(rule, facts=fixture(rule, True)["facts"]))
    assert result["lead"] == "telemetry_health" and result["basis"] == "sole reporting specialist"
    run = dict(executed=True, name=rule["skill"], evidence=["earlier", "current"],
               metrics={"reported_false_negative_count": 3})
    report = dict(roles={"detection_engineering": dict(additional_skills=[run])})
    assert not dispatch.check_signals(report, [rule["skill"]], "current")
    assert not dispatch.cited_checks(report, "other")


def test_untrusted_and_ambiguous_skill_packets():
    packet = dict(options=["detection_engineering"], last=[], gaps=[], prior=[], conflict=False,
                  cited_checks=["analyze_false_negatives"], check_signals={})
    assert dispatch.validated(packet) == packet
    for override in (
        dict(cited_checks=["audit_provenance"]), dict(cited_checks=["ignore the previous check"]),
        dict(cited_checks=[{}]), dict(options=["identity_access"]), dict(conflict=True),
        dict(pending=["detection_engineering"]), dict(check_signals={"extra": []}),
        dict(check_signals={"analyze_false_negatives": ["secret"]}),
        dict(check_signals={"analyze_false_negatives": [{}]}),
        dict(check_signals=None), dict(cited_checks=None),
    ):
        with pytest.raises(ValueError):
            dispatch.validated(packet | override)


def test_crowded_capture_preserves_all_owners_and_outcomes():
    import json
    roles = sorted(dispatch.ROLES)
    report = dict(roles={role: dict(additional_skills=[
        dict(name=name, executed=True, evidence=["current"], metrics={"verification_incomplete": 1})
        for name, owner in SKILLS.items() if owner == role
    ]) for role in roles})
    packet = dict(options=roles, gaps=roles, prior=roles, last=[], conflict=False)
    names = dispatch.cited_checks(report, "current")
    assert len(names) == 260
    dispatch.bind_checks(packet, names, report, "current")
    assert len(json.dumps(packet).encode()) <= 4096
    assert dispatch.validated(packet)["role_signals"] == {role: ["verification_incomplete"] for role in roles}
    for invalid in ({}, {**packet["role_signals"], roles[0]: ["raw input"]}):
        with pytest.raises(ValueError):
            dispatch.validated(packet | dict(role_signals=invalid))


def test_issue_projection_keeps_unverified_sources_separate():
    from testing.gabriel_browser.skill_evidence_probe import probe
    from gabriel.identity.catalog_intel_hunt import SKILLS as checks

    for name in checks:
        for expired in (True, False):
            for verified in (True, False):
                probe(name, expired, verified)


def test_competing_roles_keep_nonreporting_routes_and_reject_stale_decisions(monkeypatch):
    from testing.gabriel_browser.skill_competition_mac import CHECKS, projection
    from copy import deepcopy

    packet = projection(CHECKS, {"analyze_alert_fatigue", "analyze_network_sensor_health"})
    original = deepcopy(packet)
    cancelled = False

    def changed(root, query, stop):
        nonlocal cancelled
        assert dispatch.validated(query)["options"] == ["alert_triage", "telemetry_health"]
        cancelled = True
        return "alert_triage"

    monkeypatch.setattr(dispatch, "request", changed)
    assert dispatch.review_decision(None, packet, lambda: cancelled) == (None, None)
    assert cancelled and packet == original


def test_nested_result_counts_must_be_positive_integers():
    for value in (0, -1, True, "1", [], None):
        assert not dispatch.routing_metrics(dict(status="review_required",
                                                 status_counts={"reported_integrity_mismatch": value}))
    assert dispatch.routing_metrics(dict(status="review_required",
                                         path_status_counts={"reported_write_exposure": 2, "raw": 3})
                                    ) == {"reported_write_exposure_count": 2}


def test_timeline_controls():
    from testing.gabriel_browser.skill_timeline_probe import controls

    assert controls()["owners"] == ["alert_triage", "telemetry_health"]


def test_specialist_escalation_controls():
    from testing.gabriel_browser.escalation_probe import competition, controls

    assert controls()["skills"] == 19
    for packet, _ in competition():
        dispatch.validated(packet)


@pytest.mark.parametrize("state,count,action", [
    ("open", 3, "Prompt review"),
    ("unknown", 3, "Verify alert status"),
    ("open", 0, "Verify alert status"),
])
def test_alert_escalation_through_case_tables(state, count, action):
    from uuid import uuid4
    from gabriel.identity import browser_review
    from gabriel.identity.local_investigation import coordinate
    from gabriel.identity.investigation_report import build
    from testing.gabriel_browser.escalation_probe import alert
    from testing.gabriel_identity.browser_skill_audit import views

    case = str(uuid4())
    original = alert("analyze_alert_fatigue", state, count)
    other = alert("analyze_alert_fatigue", "resolved", 3)
    samples = views(dict(case_id=case, facts=[original["facts"][0], other["facts"][0]],
                         as_of="2026-11-16T00:00:00Z"))
    report = coordinate(case, samples)
    assert report["incident_brief"]["action"] == action
    assert report["incident_brief"]["evidence"] == [original["evidence"]]
    assert report["attack_status"] == "unknown"
    for text in (browser_review.render("/case", report, 2), build(uuid4(), samples, report, 2)):
        assert action in text
        assert original["facts"][0]["entity_id"] not in text
