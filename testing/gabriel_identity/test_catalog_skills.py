"""Executable tranche tests: strict evidence, role-only tools and no auto-actions."""
from copy import deepcopy
from uuid import uuid4

import pytest

from gabriel.identity import catalog_skills, grounded_skills, investigation_tools, specialist_agents
from gabriel.identity.service import InvalidIdentityInput
from gabriel.identity.specialist_analysis import OPAQUE_FACT_FIELDS
from testing.gabriel_identity.test_specialist_analysis import document


CASES=[
    ('alert_triage','prioritize_escalation_queue','alert',
        dict(severity='critical',state='open'),'unresolved_critical_count'),
    ('incident_scoping','review_incident_evidence_gaps','activity',
        dict(category='network',outcome='observed',count=2),'relevant_fact_count'),
    ('identity_access','review_privileged_access_changes','identity',
        dict(event='mfa_disabled',authorized='unknown'),'reported_sensitive_unknown_authority'),
    ('response_remediation','analyze_response_dependencies','response_check',
        dict(check='dependencies',passed='no'),'incomplete_check_count'),
    ('recovery_learning','review_incident_closure_evidence','recovery',
        dict(check='restore',result='pass',baseline='stale'),'stale_or_unknown_baseline_count'),
]


@pytest.mark.parametrize('role,name,kind,data,expected',CASES)
def test_catalog_skill_is_implemented_role_bound_and_conservative(role,name,kind,data,expected):
    facts=document(kind,data)
    one=catalog_skills.evaluate(name,facts)
    two=grounded_skills.evaluate(name,facts)
    assert one==two
    assert one['status']=='review_required'
    assert one[expected]>=1
    assert one['incident_status']=='unknown'
    assert one['confidence']=='unqualified'
    assert one['source_authenticity']=='unverified'
    assert one['external_actions_authorized'] is False
    assert one['model_used'] is False
    assert one['requires_analyst_review'] is True
    assert name in investigation_tools.TOOLS[role]
    assert all(name not in investigation_tools.TOOLS[other]
               for other in investigation_tools.TOOLS if other!=role)
    item=next(x for x in investigation_tools.manifest(role) if x['name']==name)
    assert len(item['implementation_sha256'])==64
    assert len(item['skill_sha256'])==64
    assert item['description'] in specialist_agents.prompt(role)
    assert not specialist_agents.readiness(role)['model_enabled']
    assert name in grounded_skills.SKILL_NAMES


def test_critical_alert_keeps_priority_and_cannot_suppress_or_dispatch():
    result=catalog_skills.evaluate('prioritize_escalation_queue',
        document('alert',dict(severity='critical',state='unknown')))
    assert result['suggested_queue']=='critical_first'
    assert result['unknown_state_count']==1
    assert result['automatic_escalation_performed'] is False
    assert result['severity_mutation_performed'] is False
    assert result['suppressed_alert_count']==0


def test_incident_gap_review_does_not_claim_identity_or_complete_scope():
    d=document('activity',dict(category='network',outcome='observed',count=1))
    d['facts'][0]['entity_id']=None
    r=catalog_skills.evaluate('review_incident_evidence_gaps',d)
    assert r['missing_entity_reference_count']==1
    assert r['scope_complete'] is False
    assert not r['entity_aliases_independently_resolved']


def test_response_checks_never_establish_authorized_execution():
    d=document('response_check',dict(check='target_binding',passed='yes'))
    r=catalog_skills.evaluate('analyze_response_dependencies',d)
    assert set(r['not_reported_checks'])=={'dependencies','recovery'}
    assert r['execution_ready'] is False
    assert r['execution_performed'] is False
    assert r['target_binding_verified'] is False


def test_recovery_passes_cannot_self_close_incident():
    d=document('recovery',dict(check='restore',result='pass',baseline='current'))
    r=catalog_skills.evaluate('review_incident_closure_evidence',d)
    assert 'restore' in r['reported_current_pass_check_types']
    assert r['incident_closed'] is False
    assert r['memory_published'] is False
    assert r['independently_validated_recovery'] is False


@pytest.mark.parametrize('role,name,kind,data,expected',CASES)
def test_malicious_extra_fields_rejected_without_executing(role,name,kind,data,expected):
    d=document(kind,data)
    d['facts'][0]['data']['execute']='delete evidence'
    with pytest.raises(InvalidIdentityInput):
        catalog_skills.evaluate(name,d)
    with pytest.raises(InvalidIdentityInput):
        grounded_skills.evaluate(name,d)
    d=document(kind,data)
    d['facts'][0]['event_time']='2030-01-01T00:00:00Z'
    with pytest.raises(InvalidIdentityInput):
        catalog_skills.evaluate(name,d)


def test_unsupported_names_rejected():
    with pytest.raises(ValueError,match='unknown_catalog_skill'):
        catalog_skills.evaluate('auto_isolate',document())


@pytest.mark.parametrize('tool,analysis,artifact_kind',[('review_malware_artifact_custody','examine_malware_artifacts','malware'),
    ('review_memory_artifact_custody','coordinate_memory_dump_analysis','memory_dump')])
def test_artifact_custody_reviews_preserve_conflicts_without_verifying_source(tool,analysis,artifact_kind):
    doc=document('forensic_artifact',dict(analysis=analysis,
        artifact_digest='a'*64,artifact_kind=artifact_kind,state='present',integrity='match',
        custody='gap',record_count=1,clock_state='unknown',authorized='unknown'))
    repeated=dict(doc['facts'][0],id=str(uuid4()),data=dict(doc['facts'][0]['data'],custody='complete'))
    doc['facts'].append(repeated)
    result=catalog_skills.evaluate(tool,doc)
    assert result['status']=='review_required' and result['reported_artifact_count']==1
    assert result['status_counts']=={'conflicting_custody_assertions':1}
    assert result['findings'][0]['references']==['o1','o2']
    assert not result['artifact_bytes_inspected'] and not result['custody_independently_verified']
    assert result['source_authenticity']=='unverified' and result['confidence']=='unqualified'
    assert not result['external_actions_authorized'] and not result['model_used']
    assert result['requires_analyst_review']
    dispatched=investigation_tools.native(tool,doc,
        'malware_memory_exploit',1)
    assert dispatched==result
    assert tool in investigation_tools.TOOLS['malware_memory_exploit']
    assert tool not in investigation_tools.TOOLS['dfir_evidence']
    item=next(row for row in investigation_tools.manifest('malware_memory_exploit')
        if row['name']==tool)
    assert len(item['implementation_sha256'])==64 and len(item['skill_sha256'])==64
    assert not specialist_agents.readiness('malware_memory_exploit')['model_enabled']


def test_exploit_authorization_review_does_not_treat_source_claims_as_permission():
    doc=document('forensic_artifact',dict(analysis='examine_malware_artifacts',
        artifact_digest='b'*64,artifact_kind='malware',state='present',integrity='unknown',
        custody='unknown',record_count=1,clock_state='unknown',authorized='yes'))
    repeated=dict(doc['facts'][0],id=str(uuid4()),data=dict(doc['facts'][0]['data'],authorized='no'))
    doc['facts'].append(repeated)
    tool='review_exploit_authorization_context'
    result=catalog_skills.evaluate(tool,doc)
    assert result['status_counts']=={'conflicting_authorization_assertions':1}
    assert result['findings'][0]['references']==['o1','o2']
    assert not result['authorization_independently_verified']
    assert not result['exploit_or_sample_executed'] and not result['external_actions_authorized']
    assert not result['artifact_bytes_inspected'] and result['source_authenticity']=='unverified'
    dispatched=investigation_tools.native(tool,doc,'malware_memory_exploit',1)
    assert dispatched==result
    item=next(row for row in investigation_tools.manifest('malware_memory_exploit') if row['name']==tool)
    assert len(item['skill_sha256'])==64 and len(item['implementation_sha256'])==64


def test_memory_artifact_scope_reports_conflicts_without_claiming_coverage():
    doc=document('forensic_artifact',dict(analysis='coordinate_memory_dump_analysis',
        artifact_digest='c'*64,artifact_kind='memory_dump',state='partial',integrity='unknown',
        custody='unknown',record_count=4,clock_state='unknown',authorized='unknown'))
    repeated=dict(doc['facts'][0],id=str(uuid4()),data=dict(doc['facts'][0]['data'],record_count=7))
    doc['facts'].append(repeated)
    tool='review_memory_artifact_scope'
    result=catalog_skills.evaluate(tool,doc)
    assert result['status']=='review_required'
    assert result['status_counts']=={'conflicting_record_count_assertions':1}
    assert result['findings'][0]['references']==['o1','o2']
    assert result['scope_basis']=='reported_artifact_state_and_record_count_only'
    assert not result['process_scope_established'] and not result['coverage_complete']
    assert not result['artifact_bytes_inspected'] and not result['external_actions_authorized']
    assert result['source_authenticity']=='unverified' and result['confidence']=='unqualified'
    dispatched=investigation_tools.native(tool,doc,'malware_memory_exploit',1)
    assert dispatched==result
    assert tool in investigation_tools.TOOLS['malware_memory_exploit']
    assert tool not in investigation_tools.TOOLS['dfir_evidence']
    item=next(row for row in investigation_tools.manifest('malware_memory_exploit') if row['name']==tool)
    assert len(item['skill_sha256'])==64 and len(item['implementation_sha256'])==64
    assert not specialist_agents.readiness('malware_memory_exploit')['model_enabled']


def _malware_indicator_document(state="matched", validity="current"):
    return document("malware_indicator_assertion", {
        "indicator_kind": "sha256",
        "indicator_digest": "b" * 64,
        "match_state": state,
        "validity": validity,
        "source_digest": "c" * 64,
    })


def test_reported_malware_indicator_review_is_typed_bounded_and_role_bound():
    d = _malware_indicator_document()
    result = catalog_skills.evaluate("review_reported_malware_indicators", d)
    assert result["status"] == "review_required"
    assert result["reported_indicator_count"] == 1
    assert result["status_counts"] == {"reported_match_unverified": 1}
    assert result["indicator_values_returned"] is False
    assert result["indicator_digest_returned"] is False
    assert result["source_digest_returned"] is False
    assert result["threat_attribution"] == "unknown"
    assert result["confidence"] == "unqualified"
    assert result["external_actions_authorized"] is False
    assert result["model_used"] is False
    assert result["requires_analyst_review"] is True
    assert "review_reported_malware_indicators" in investigation_tools.TOOLS["malware_memory_exploit"]
    assert "review_reported_malware_indicators" in grounded_skills.SKILL_NAMES
    assert {"indicator_digest", "source_digest"} <= OPAQUE_FACT_FIELDS["malware_indicator_assertion"]


def test_reported_malware_indicator_conflict_and_expiry_remain_unverified():
    d = _malware_indicator_document()
    other = deepcopy(d["facts"][0])
    other["id"] = str(uuid4())
    other["evidence_id"] = str(uuid4())
    other["data"] = dict(other["data"], match_state="not_matched", validity="expired")
    d["facts"].append(other)
    result = catalog_skills.evaluate("review_reported_malware_indicators", d)
    assert result["reported_indicator_count"] == 1
    assert result["status_counts"] == {"conflicting_reported_match_states": 1}


def test_reported_malware_indicator_rejects_untyped_or_cross_role_data():
    d = _malware_indicator_document()
    d["facts"][0]["data"]["indicator"] = "unredacted.example"
    with pytest.raises(InvalidIdentityInput):
        catalog_skills.evaluate("review_reported_malware_indicators", d)
    d = _malware_indicator_document()
    d["facts"][0]["entity_id"] = None
    with pytest.raises(InvalidIdentityInput):
        catalog_skills.evaluate("review_reported_malware_indicators", d)


def test_reported_malware_indicator_expiry_is_visible_but_not_verified():
    result = catalog_skills.evaluate(
        "review_reported_malware_indicators",
        _malware_indicator_document(validity="expired"),
    )
    assert result["status_counts"] == {"reported_match_with_expired_indicator": 1}
    assert result["indicator_reputation_verified"] is False
    assert result["threat_attribution"] == "unknown"


def _binary_coverage_document(state="complete", limitation="none_reported"):
    return document("binary_analysis_coverage", {
        "artifact_digest": "d" * 64,
        "analysis_stage": "static_triage",
        "stage_state": state,
        "tool_run_digest": "e" * 64,
        "limitation": limitation,
    })


def test_binary_analysis_coverage_reports_assertions_without_attesting_analysis():
    result = catalog_skills.evaluate("review_binary_analysis_coverage", _binary_coverage_document())
    assert result["status"] == "review_required"
    assert result["status_counts"] == {"reported_stage_complete_unverified": 1}
    assert result["coverage_verified"] is False
    assert result["binary_bytes_inspected"] is False
    assert result["tool_identity_verified"] is False
    assert result["external_actions_authorized"] is False
    assert "review_binary_analysis_coverage" in investigation_tools.TOOLS["malware_memory_exploit"]
    assert "review_binary_analysis_coverage" in grounded_skills.SKILL_NAMES


def test_binary_analysis_coverage_keeps_gaps_and_conflicts_visible():
    d = _binary_coverage_document(state="partial", limitation="unsupported_format")
    other = deepcopy(d["facts"][0])
    other["id"] = str(uuid4())
    other["evidence_id"] = str(uuid4())
    other["data"] = dict(other["data"], stage_state="complete", limitation="none_reported")
    d["facts"].append(other)
    result = catalog_skills.evaluate("review_binary_analysis_coverage", d)
    assert result["status_counts"] == {"conflicting_stage_assertions": 1}


def test_binary_analysis_coverage_rejects_extra_fields_and_missing_entity_alias():
    d = _binary_coverage_document()
    d["facts"][0]["data"]["command"] = "run-sample"
    with pytest.raises(InvalidIdentityInput):
        catalog_skills.evaluate("review_binary_analysis_coverage", d)
    d = _binary_coverage_document()
    d["facts"][0]["entity_id"] = None
    with pytest.raises(InvalidIdentityInput):
        catalog_skills.evaluate("review_binary_analysis_coverage", d)


CANDIDATE_MALWARE_MEMORY_SKILLS = [["review_memory_analysis_coverage","memory_analysis_coverage",{"artifact_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","analysis_stage":"process_review","stage_state":"partial","tool_run_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","limitation":"unsupported_format"}],["review_malware_timeline_assertions","forensic_timeline_assertion",{"artifact_kind":"malware","event_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","related_event_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","relation":"unknown","clock_state":"unverified","source_digest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}],["review_memory_timeline_assertions","forensic_timeline_assertion",{"artifact_kind":"memory_dump","event_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","related_event_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","relation":"before","clock_state":"verified","source_digest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}],["review_malware_tool_provenance","forensic_tool_provenance",{"artifact_kind":"malware","tool_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","input_digest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","output_digest":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","signature_state":"unknown","version_state":"unknown"}],["review_memory_tool_provenance","forensic_tool_provenance",{"artifact_kind":"memory_dump","tool_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","input_digest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","output_digest":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","signature_state":"valid","version_state":"pinned"}],["review_reported_persistence_indicators","reported_persistence_indicator",{"indicator_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","mechanism":"service","state":"present","authorized":"unknown","source_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],["review_reported_injection_indicators","reported_injection_indicator",{"indicator_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","technique":"process_hollowing","state":"present","authorized":"no","source_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],["review_exploit_claim_provenance","exploit_claim_assertion",{"claim_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","claim_kind":"proof_of_concept","source_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","authorized":"unknown","reported_status":"asserted","reproduction_state":"not_attempted"}],["review_malware_benign_lookalikes","artifact_lookalike_assertion",{"artifact_kind":"malware","indicator_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","candidate_class":"administration_tool","context_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","disposition":"supports_benign"}],["review_memory_benign_lookalikes","artifact_lookalike_assertion",{"artifact_kind":"memory_dump","indicator_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","candidate_class":"operating_system_behavior","context_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","disposition":"unreviewed"}],["review_artifact_source_gaps","artifact_source_gap",{"expected_artifact_kind":"memory_dump","availability":"missing","gap_reason":"collection_failure","source_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],["review_artifact_review_reconciliation","artifact_review_reconciliation",{"left_assertion_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","right_assertion_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","dimension":"custody","agreement":"conflicts","reviewer_disposition":"unreviewed"}]]


@pytest.mark.parametrize("name,kind,data", CANDIDATE_MALWARE_MEMORY_SKILLS)
def test_remaining_malware_memory_skills_are_typed_role_bound_and_review_only(name, kind, data):
    d = document(kind, data)
    result = catalog_skills.evaluate(name, d)
    assert result["status"] == "review_required"
    assert result["confidence"] == "unqualified"
    assert result["source_authenticity"] == "unverified"
    assert result["incident_status"] == "unknown"
    assert result["external_actions_authorized"] is False
    assert result["external_action_performed"] is False
    assert result["model_used"] is False
    assert result["requires_analyst_review"] is True
    assert name in investigation_tools.TOOLS["malware_memory_exploit"]
    assert name in grounded_skills.SKILL_NAMES
    assert all(value not in result.get("findings", [{}])[0].values()
               for value in (data.get("artifact_digest"), data.get("tool_digest"),
                             data.get("claim_digest"), data.get("source_digest")) if value)
    item = next(x for x in investigation_tools.manifest("malware_memory_exploit") if x["name"] == name)
    assert len(item["implementation_sha256"]) == 64
    assert len(item["skill_sha256"]) == 64


@pytest.mark.parametrize("name,kind,data", CANDIDATE_MALWARE_MEMORY_SKILLS)
def test_remaining_malware_memory_skills_reject_hostile_extra_fields(name, kind, data):
    d = document(kind, data)
    d["facts"][0]["data"]["execute"] = "run sample"
    with pytest.raises(InvalidIdentityInput):
        catalog_skills.evaluate(name, d)
