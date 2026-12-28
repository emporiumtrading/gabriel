"""Synthetic cases. No external inference or analyst acceptance."""
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from gabriel.identity.route_learning import examples, recommendation, VERSION
from gabriel.identity.specialist_contracts import ROLES
from gabriel.identity.local_investigation import LocalRoom
from testing.gabriel_identity.test_local_investigation import record


def lesson(case, lead, target, **changes):
    meta = dict(
        scope="organization",
        kind="preference",
        case_id=str(case),
        topic="routing.test",
        status="analyst_validated_reference",
        content_integrity="verified_on_this_read",
    )
    meta.update(changes)
    return SimpleNamespace(
        metadata=meta, reveal=lambda: json.dumps([VERSION, lead, target]).encode()
    )


@pytest.mark.parametrize("i", range(len(ROLES)))
def test_held_out_case_and_role_boundary(i):
    lead, target, other = ROLES[i], ROLES[(i + 1) % 13], ROLES[(i + 2) % 13]
    rows = [lesson(uuid4(), lead, target) for _ in range(5)]
    for held in rows:
        data = examples(rows, held.metadata["case_id"])
        assert len(data) == 4
        assert recommendation(data, lead, [other, target]) == target
        assert recommendation(data, lead, [other]) is None
        assert recommendation(data, other, [lead, target]) is None
        assert recommendation(data, lead, [target, other]) is None


def test_contradictions_and_stale_or_narrow_scope_abstain():
    a, b, c = ROLES[:3]
    case = uuid4()
    rows = [
        lesson(case, a, b),
        lesson(case, a, c),
        lesson(uuid4(), a, b, status="pending"),
        lesson(uuid4(), a, b, content_integrity="stale"),
        lesson(uuid4(), a, b, scope="case"),
        lesson(uuid4(), a, "navigate"),
        lesson(uuid4(), a, b, topic="other"),
    ]
    assert examples(rows, uuid4()) == []
    labels = [lesson(uuid4(), a, x) for x in [b, c, b, c]]
    assert recommendation(examples(labels, uuid4()), a, [b, c]) is None
    assert (
        recommendation(examples([lesson(case, a, b)] * 5, uuid4()), a, [c, b]) is None
    )


def test_artifact_and_recovery_review_is_evidence_bound():
    room = LocalRoom(uuid4())
    a = record(room, 1, "Memory dump SHA256: " + "a" * 64)
    b = record(room, 2, "Restore check failed\nResponse dependency check failed")
    report = room.read(room.case, [a, b])
    assert set(report["catalog"]["by_role"]) == set(ROLES)
    assert all(row["registered"] == 20 for row in report["catalog"]["by_role"].values())
    for role, name, source in [
        ("dfir_evidence", "coordinate_memory_dump_analysis", a),
        ("malware_memory_exploit", "review_memory_dump_integrity", a),
        ("malware_memory_exploit", "review_memory_artifact_scope", a),
        ("response_remediation", "analyze_response_dependencies", b),
        ("recovery_learning", "review_incident_closure_evidence", b),
    ]:
        run = next(
            r for r in report["roles"][role]["additional_skills"] if r["name"] == name
        )
        assert run["executed"] and run["evidence"] == [source]


# Held outside runtime training. These check vocabulary transfer, not incident accuracy.
EXAMS = {
    "verify_log_source_integrity": "collector stream lost continuity after maintenance",
    "deduplicate_alert_clusters": "mirrored notifications appear repeated across tenants",
    "reconstruct_attack_chain": "timestamp sequences disagree with reported chronology",
    "enrich_attack_techniques": "compare behavior mappings against technique identifiers",
    "detect_living_off_land_activity": "signed native utilities were used during administration",
    "analyze_windows_event_artifacts": "Windows provider channel records require validation",
    "map_attack_coverage": "rule blind spots when telemetry disappears",
    "interpret_cvss_risk": "severity vectors omit compensating controls",
    "review_active_directory_posture": "domain trust and controller policy changed",
    "review_aws_security_posture": "IAM bucket permissions in AWS accounts",
    "plan_incident_response": "approval and rollback boundaries for containment options",
    "assess_disaster_recovery_readiness": "restoration readiness objectives for service continuity",
    "review_malware_memory_artifacts": "volatile capture hashes for a reported sample",
}


@pytest.mark.parametrize("target", EXAMS)
def test_worker_and_lead_exam(target):
    from gabriel.identity.specialist_team import train
    from gabriel.identity.catalog_skills import SKILLS

    lead, models = train()
    owner = SKILLS[target]
    assert set(models) == set(ROLES)
    model = models[owner]
    assert len(model.groups) == 20
    assert model.predict(EXAMS[target], list(model.groups)) == target
    assert lead.predict(EXAMS[target], ROLES) == owner
    for ranker in (lead, model):
        assert ranker.predict("unrelated sports weather", list(ranker.groups)) is None


def test_peer_needs_matching_source():
    from gabriel.identity.specialist_team import Specialist

    agent = Specialist("identity_access")
    agent.runs = [
        dict(
            executed=True,
            name="review_privileged_access_changes",
            evidence=["a", "c", "b"],
            status="review",
        )
    ]
    assert agent.respond("privilege", {"d"}) is None
    assert agent.respond("privilege", {"b", "a"})["evidence"] == ["a", "b"]
    agent.runs[0]["executed"] = False
    assert agent.respond("privilege", {"a"}) is None


@pytest.mark.parametrize(
    "role,text",
    [
        ("telemetry_health", "Telemetry missing"),
        ("alert_triage", "High alert open"),
        ("incident_scoping", "Failed login: 3"),
        ("threat_intelligence", "Indicator match valid until 2027-03-03T00:00:00Z"),
        ("threat_hunting", "Successful login: 4"),
        ("dfir_evidence", "Case worksheet"),
        (
            "detection_engineering",
            "Benign detection trial: expected miss, observed match",
        ),
        ("exposure_vulnerability", "Critical exposure: reachable"),
        ("identity_access", "MFA disabled"),
        ("cloud_supply_chain", "Policy drift detected"),
        ("response_remediation", "Response dependency check failed"),
        ("recovery_learning", "Restore check failed"),
        ("malware_memory_exploit", "Malware artifact SHA256: " + "b" * 64),
    ],
)
def test_worker_uses_real_evidence_and_negative_control(role, text):
    room = LocalRoom(uuid4())
    ref = record(room, 1, text)
    report = room.read(room.case, [ref])
    run = report["roles"][role]["skill"]
    assert run["executed"] and run["evidence"] == [ref]
    if role == "dfir_evidence":
        # Even an empty page has capture provenance.
        assert run["name"] == "validate_evidence_provenance"
        return
    blank = LocalRoom(uuid4())
    other = record(blank, 1, "Documentation example: " + text)
    assert not blank.read(blank.case, [other])["roles"][role]["skill"]["executed"]


def test_peer_rechecks_after_later_observation():
    from gabriel.identity.specialist_team import peer_reviews

    def result():
        return dict(
            skill=dict(name="test", executed=False, evidence=[]),
            additional_skills=[],
            challenge="timing",
        )

    roles = {"identity_access": result(), "incident_scoping": result()}
    peer_reviews(roles)
    assert all("peer_review" not in r for r in roles.values())
    for role in roles.values():
        role["additional_skills"].append(
            dict(
                name="timing",
                executed=True,
                evidence=["Q3"],
                status="local_aggregate_comparison",
            )
        )
    peer_reviews(roles)
    assert all(r["peer_review"]["evidence"] == ["Q3"] for r in roles.values())
    roles["identity_access"]["additional_skills"].clear()
    peer_reviews(roles)
    assert all("peer_review" not in r for r in roles.values())
