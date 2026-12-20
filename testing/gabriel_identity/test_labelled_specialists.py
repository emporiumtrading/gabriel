"""Synthetic routing and urgency labels, independent of the rule registry. No model inference."""
from uuid import uuid4

import pytest

from gabriel.identity.specialist_analysis import analyze
from gabriel.identity.specialist_contracts import ROLES
from testing.gabriel_identity.test_specialist_analysis import CASES, document

# The controls preserve the original fact type while removing the reported concern.
CONTROLS = {
    'telemetry_health': dict(state='available'),
    'alert_triage': dict(state='resolved'),
    'incident_scoping': dict(outcome='blocked'),
    'threat_intelligence': dict(valid_until='2026-10-20T12:00:00Z'),
    'threat_hunting': dict(outcome='blocked'),
    'dfir_evidence': dict(integrity='match', custody='complete'),
    'detection_engineering': dict(matched=True),
    'exposure_vulnerability': dict(mitigated='yes'),
    'identity_access': dict(authorized='yes'),
    'cloud_supply_chain': dict(authorized='yes'),
    'response_remediation': dict(passed='no'),
    'recovery_learning': dict(result='pass'),
    'malware_memory_exploit': dict(integrity='match', custody='complete'),
}
SHARED = {
    'forensic_artifact': {'dfir_evidence', 'malware_memory_exploit'},
    'activity': {'incident_scoping', 'threat_hunting', 'identity_access', 'alert_triage'},
    'identity': {'incident_scoping', 'threat_hunting', 'identity_access'},
    'cloud': {'incident_scoping', 'threat_hunting', 'cloud_supply_chain'},
    'alert': {'incident_scoping', 'alert_triage'},
}


@pytest.mark.parametrize('role', ROLES)
@pytest.mark.parametrize('example', CASES, ids=lambda example: example[0])
@pytest.mark.parametrize('control', [False, True], ids=['original', 'control'])
def test_labelled_decision(role, example, control):
    owner, kind, data, _, urgency = example
    relevant = role in SHARED.get(kind, {owner})
    packet = document(kind, {**data, **(CONTROLS[owner] if control else {})})
    result = analyze(role, packet, 'evidence/' + str(uuid4()))
    expected = 'review' if relevant else 'visibility_gap'
    # Both artifact reviewers must flag an integrity or custody discrepancy.
    if not control and (role == owner or (kind == 'forensic_artifact' and role == 'dfir_evidence')):
        expected = urgency
    assert result['urgency'] == expected
    assert result['incident_assessment'] == ('bounded_rule_review' if relevant else 'abstained')
    # A benign alternative is also a hypothesis. It must not escalate a control.
    alternative = relevant and role in {'threat_hunting', 'malware_memory_exploit'}
    assert bool(result['hypotheses']) == (expected == 'urgent_review' or alternative)
    if alternative and expected == 'review':
        assert 'explanation' in result['hypotheses'][0]['statement']
    assert result['attack_status'] == 'unknown' and not result['external_actions_authorized']
    if result['hypotheses']:
        assert all(h['references'] == ['evidence/' + packet['facts'][0]['evidence_id']]
                   for h in result['hypotheses'])
