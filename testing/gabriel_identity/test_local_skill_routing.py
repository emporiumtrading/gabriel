"""Local selection from the repository's synthetic typed catalog fixtures."""
from copy import deepcopy
from uuid import uuid4

import pytest
from gabriel.identity.local_investigation import additional_skills
from gabriel.identity.specialist_analysis import validate_document
from testing.gabriel_identity import (
    test_catalog_intel_hunt as intel,
    test_catalog_telemetry_triage as triage,
    test_catalog_scope_extended as scope,
    test_catalog_detection as detection,
    test_catalog_exposure_cloud_extended as exposure,
)


@pytest.mark.parametrize("name", sorted(intel.SKILLS))
def test_behavior_and_topic_routing(name):
    role = intel.SKILLS[name]
    fact = (
        intel.hunt(intel.HUNT_SKILLS[name])
        if name in intel.HUNT_SKILLS
        else intel.intelligence(intel.INTELLIGENCE_SKILLS[name])
    )
    doc = intel.packet(fact)
    validate_document(doc, doc["case_id"])
    before = deepcopy(doc)
    (skill,) = additional_skills(role, doc)
    assert skill["name"] == name and skill["metrics"]["reported_item_count"] == 1
    assert skill["evidence"] == [fact["evidence_id"]]
    assert additional_skills("identity_access", doc) == [] and before == doc


@pytest.mark.parametrize("name", sorted(triage.SKILLS))
def test_select_only_the_claimed_metric_or_signal(name):
    factory = (
        triage.telemetry_fact if name in triage.TELEMETRY_SKILLS else triage.alert_fact
    )
    doc = dict(triage.packet([factory(1, name)]), version="specialist-facts-v1")
    validate_document(doc, doc["case_id"])
    (skill,) = additional_skills(triage.SKILLS[name], doc)
    assert skill["name"] == name and skill["metrics"]["supplied_fact_count"] == 1
    assert not additional_skills("threat_hunting", doc)


def test_scope_selects_each_supported_relationship_with_isolated_refs():
    facts = [scope.fact(i, n) for i, n in enumerate(sorted(scope.SKILLS), 1)]
    doc = scope.packet(facts)
    validate_document(doc, doc["case_id"])
    runs = additional_skills("incident_scoping", doc)
    assert len(runs) == len(facts)
    for run, f in zip(runs, facts):
        assert run["name"] == f["data"]["check"]
        assert run["evidence"] == [f["evidence_id"]]
        assert run["metrics"]["unverified_clock_count"] == 1


@pytest.mark.parametrize("name", sorted(exposure.catalog.SKILLS))
def test_exposure_selection(name):
    doc = exposure.packet(name)
    role = exposure.catalog.SKILLS[name]
    runs = additional_skills(role, doc)
    assert name in {r["name"] for r in runs}
    assert not additional_skills("threat_hunting", doc)


def test_contradictory_trials_remain_visible_to_both_checks():
    doc = detection.document("detection_trial", detection.trial())
    doc["facts"].append(
        dict(
            doc["facts"][0],
            id=str(uuid4()),
            evidence_id=str(uuid4()),
            data=detection.trial(cohort="benign"),
        )
    )
    runs = additional_skills("detection_engineering", doc)
    assert {r["name"] for r in runs} == {
        "analyze_false_negatives",
        "review_false_positive_fixtures",
    }
    assert all(len(r["evidence"]) == 2 for r in runs)


def test_identity_mixed_input_uses_each_skill_with_scoped_evidence():
    from testing.gabriel_identity import test_catalog_identity_expansion as identity

    doc = identity.packet()
    runs = {s["name"]: s for s in additional_skills("identity_access", doc)}
    assert set(runs) == set(identity.SKILLS)
    assert (
        runs["review_active_directory_posture"]["evidence"]
        != runs["review_entra_id_posture"]["evidence"]
    )
    assert (
        runs["analyze_service_account_security"]["metrics"]["interactive_login_count"]
        == 1
    )
    assert not additional_skills("threat_intelligence", doc)


def test_response_and_recovery_skills_are_role_scoped():
    from testing.gabriel_identity import test_catalog_response_recovery as response

    for name, role in response.catalog.SKILLS.items():
        doc = response.packet(*response.case_for(name))
        (skill,) = additional_skills(role, doc)
        assert skill["name"] == name and skill["evidence"] == [
            doc["facts"][0]["evidence_id"]
        ]
        assert not additional_skills("alert_triage", doc)
