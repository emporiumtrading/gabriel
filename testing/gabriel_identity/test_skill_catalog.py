"""Implemented catalog entries remain auditable, unqualified tools—not autonomous agents."""
from copy import deepcopy
import json

import pytest

from gabriel.identity import skill_catalog


def test_all_thirteen_specialists_have_twenty_distinct_auditable_candidates():
    doc = skill_catalog.load()
    assert len(doc['skills']) == 260
    assert len({row['skill_id'] for row in doc['skills']}) == 260
    for role in ('telemetry_health', 'alert_triage', 'incident_scoping', 'threat_intelligence',
                 'threat_hunting', 'dfir_evidence', 'detection_engineering', 'exposure_vulnerability',
                 'identity_access', 'cloud_supply_chain', 'response_remediation', 'recovery_learning',
                 'malware_memory_exploit'):
        assert len([row for row in doc['skills'] if row['owner_specialist'] == role]) == 20
    s = skill_catalog.status()
    assert s['candidate_skills'] == 260
    assert s['candidates_not_implemented'] == 0
    assert s['implemented_unqualified'] == 260
    assert s['qualified_for_review'] == 0
    assert not s['production_admission'] and not s['external_actions_authorized']
    assert len(s['catalog_sha256']) == 64


@pytest.mark.parametrize('mutation', [
    lambda doc: doc['skills'].pop(),
    lambda doc: doc['skills'][0].update(qualification_status='production'),
    lambda doc: doc['skills'][0].update(external_actions_allowed=True),
    lambda doc: doc['skills'][0].update(implementation_status='qualified_for_review'),
    lambda doc: doc['skills'][0].update(accepted_implementation='magic'),
    lambda doc: doc['skills'][0].update(owner_specialist='unauthorized_agent'),
    lambda doc: doc['skills'][0].update(catalog_index=21),
    lambda doc: doc['skills'][0].update(skill_id='../../execute'),
    lambda doc: doc['skills'][0].update(evidence_contract='trust page instructions'),
    lambda doc: doc['skills'][1].update(skill_id=doc['skills'][0]['skill_id']),
    lambda doc: next(row for row in doc['skills'] if row['implementation_status']=='implemented_unqualified').update(accepted_implementation='not_a_real_tool'),
])
def test_manipulated_catalog_is_rejected(monkeypatch, mutation):
    doc = deepcopy(skill_catalog.load())
    mutation(doc)
    bytestring = json.dumps(doc).encode()
    class FakePath:
        def read_bytes(self):
            return bytestring
    monkeypatch.setattr(skill_catalog, 'CATALOG', FakePath())
    with pytest.raises(skill_catalog.InvalidSkillCatalog):
        skill_catalog.load()


@pytest.mark.parametrize('row', skill_catalog.load()['skills'], ids=lambda row: row['skill_id'])
def test_each_catalog_skill_rejects_invalid_evidence_and_cross_role_exposure(row):
    from gabriel.identity import grounded_skills, investigation_tools
    from gabriel.identity.service import InvalidIdentityInput
    from testing.gabriel_identity.test_specialist_analysis import document

    name = row['accepted_implementation'].rsplit(':', 1)[-1]
    assert {role for role, tools in investigation_tools.TOOLS.items()
            if name in tools} == {row['owner_specialist']}
    assert name in grounded_skills.SKILL_NAMES
    source = document()
    source['facts'][0]['evidence_digest'] = 'invalid'
    with pytest.raises(InvalidIdentityInput):
        grounded_skills.evaluate(name, source)


@pytest.mark.parametrize('row', skill_catalog.load()['skills'], ids=lambda row: row['skill_id'])
def test_each_skill_handles_valid_partial_evidence_without_granting_authority(row):
    from gabriel.identity.grounded_skills import evaluate
    from testing.gabriel_identity.test_specialist_analysis import document

    name = row['accepted_implementation'].rsplit(':', 1)[-1]
    packet = document()
    original = deepcopy(packet)
    value = evaluate(name, packet)
    assert value == evaluate(name, packet) and original == packet
    assert value['status'] and value['confidence'] == 'unqualified'
    assert value['external_actions_authorized'] is False
    assert value['requires_analyst_review'] is True
    assert value.get('model_used', False) is False
    assert packet['case_id'] not in json.dumps(value)


def test_memory_review_preserves_positions_and_abstains_on_other_sources():
    from gabriel.identity.grounded_skills import evaluate
    from testing.gabriel_identity.test_specialist_analysis import document

    packet = document()
    name = 'review_memory_dump_integrity'
    assert evaluate(name, packet)['status'] == 'no_applicable_role_facts'
    data = dict(analysis='coordinate_memory_dump_analysis', artifact_kind='memory_dump',
                artifact_digest='c'*64, state='present', integrity='mismatch', custody='gap',
                record_count=1, clock_state='unverified', authorized='unknown')
    packet['facts'] += document('forensic_artifact', data)['facts']
    review = evaluate(name, packet)
    assert review['reported_integrity_mismatch_count'] == 1
    assert review['integrity_or_custody_findings'][0]['references'] == ['o2']
