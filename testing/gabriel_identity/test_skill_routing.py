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
        assert result["first"] == result["lead"] == calls[-1]
        assert result["basis"] == "local model priority"
    assert len(calls) == 78


def test_only_current_issue_crosses_the_queue(monkeypatch):
    def choose(root, packet, cancelled):
        issues = dispatch.validated(packet)["check_signals"]
        assert issues == {"analyze_false_negatives": [], "analyze_network_sensor_health": ["reported_adverse_state_count"]}
        return "telemetry_health"

    monkeypatch.setattr(dispatch, "request", choose)
    rows = {r["role"]: r for r in exercises()}
    rule = rows["detection_engineering"]
    exercise(rows["telemetry_health"], dict(rule, facts=fixture(rule, True)["facts"]))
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
