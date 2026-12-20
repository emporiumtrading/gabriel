"""Bounded implementations from the 240-skill expansion.

Pure, conservative summaries over the existing verified-entrypoint typed facts.
These kernels do not receive credentials, access live systems or authorize actions.
"""
from collections import Counter
from datetime import datetime

from gabriel.identity import (catalog_cloud, catalog_dfir, catalog_dfir_artifacts,
    catalog_exposure_cloud_extended, catalog_hardening, catalog_identity, catalog_intel_hunt,
    catalog_intelligence, catalog_response_recovery, catalog_scope, catalog_scope_extended,
    catalog_telemetry_triage)
from gabriel.identity.catalog_detection import (METADATA_SKILLS, analyze_false_negatives,
    review_detection_metadata, review_false_positive_fixtures,
    review_detection_fixture_divergence, review_detection_engine_drift)
from gabriel.identity.catalog_detection_sources import FORMAT_NAMES, evaluate as evaluate_detection_source
from gabriel.identity.catalog_exposure import review_vulnerability_sla
from gabriel.identity.catalog_hunting import review_powershell_activity
from gabriel.identity.catalog_recovery import review_recovery_point, review_recovery_time
from gabriel.identity.catalog_telemetry import map_source_coverage
from gabriel.identity.catalog_timeline import normalize_incident_timeline
from gabriel.identity.specialist_analysis import validate_document

VERSION='gabriel-catalog-260-v1'
SKILLS={
    **catalog_cloud.SKILLS,
    **catalog_dfir.SKILLS,
    **catalog_identity.SKILLS,
    **catalog_scope.SKILLS,
    **catalog_intelligence.SKILLS,
    **catalog_hardening.SKILLS,
    **catalog_telemetry_triage.SKILLS,
    **catalog_intel_hunt.SKILLS,
    **catalog_exposure_cloud_extended.SKILLS,
    **catalog_response_recovery.SKILLS,
    **catalog_dfir_artifacts.SKILLS,
    **catalog_scope_extended.SKILLS,
    'review_vulnerability_sla': 'exposure_vulnerability',
    'normalize_incident_timeline': 'incident_scoping',
    'review_powershell_activity': 'threat_hunting',
    'review_recovery_point': 'recovery_learning',
    'review_recovery_time': 'recovery_learning',
    'map_source_coverage': 'telemetry_health',
    'analyze_false_negatives': 'detection_engineering',
    **{name: 'detection_engineering' for name in METADATA_SKILLS | FORMAT_NAMES.keys()},
    'review_false_positive_fixtures': 'detection_engineering',
    'review_detection_fixture_divergence': 'detection_engineering',
    'review_detection_engine_drift': 'detection_engineering',
    'prioritize_escalation_queue':'alert_triage',
    'review_incident_evidence_gaps':'incident_scoping',
    'review_privileged_access_changes':'identity_access',
    'analyze_response_dependencies':'response_remediation',
    'review_incident_closure_evidence':'recovery_learning',
    'review_malware_memory_artifacts':'malware_memory_exploit',
    'review_memory_dump_integrity':'malware_memory_exploit',
    'review_malware_artifact_custody':'malware_memory_exploit',
    'review_memory_artifact_custody':'malware_memory_exploit',
    'review_memory_artifact_scope':'malware_memory_exploit',
    'review_exploit_authorization_context':'malware_memory_exploit',
}


def _at(s):
    return datetime.fromisoformat(s.replace('Z','+00:00'))


def evaluate(name, document, *, verified_refs=None):
    if name not in SKILLS:
        raise ValueError('unknown_catalog_skill')
    if name in catalog_cloud.SKILLS:
        return catalog_cloud.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_intelligence.SKILLS:
        return catalog_intelligence.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_dfir.SKILLS:
        return catalog_dfir.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_identity.SKILLS:
        return catalog_identity.evaluate(name, document)
    if name in catalog_scope.SKILLS:
        return catalog_scope.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_hardening.SKILLS:
        return catalog_hardening.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_telemetry_triage.SKILLS:
        refs = None if verified_refs is None else tuple(
            ref.get('ref') if type(ref) is dict else ref for ref in verified_refs)
        return catalog_telemetry_triage.evaluate(name, document, verified_refs=refs)
    if name in catalog_intel_hunt.SKILLS:
        return catalog_intel_hunt.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_exposure_cloud_extended.SKILLS:
        return catalog_exposure_cloud_extended.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_response_recovery.SKILLS:
        return catalog_response_recovery.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_dfir_artifacts.SKILLS:
        return catalog_dfir_artifacts.evaluate(name, document, verified_refs=verified_refs)
    if name in catalog_scope_extended.SKILLS:
        return catalog_scope_extended.evaluate(name, document, verified_refs=verified_refs)
    if name == 'review_malware_memory_artifacts':
        validate_document(document, document.get('case_id'))
        artifacts = [f for f in document['facts'] if f['type'] == 'forensic_artifact' and f['data']['artifact_kind'] in {'malware', 'memory_dump'}]
        mismatches = [f for f in artifacts if f['data']['integrity'] == 'mismatch' or f['data']['custody'] == 'gap']
        return dict(version='malware-memory-review-v1', skill=name, role=SKILLS[name],
            status='review_required' if artifacts else 'no_applicable_role_facts',
            supplied_fact_count=len(artifacts), reported_artifact_count=len({f['data']['artifact_digest'] for f in artifacts}),
            integrity_or_custody_discrepancy_count=len(mismatches), artifact_bytes_inspected=False,
            sample_executed=False, exploit_executed=False, memory_instructions_executed=False,
            source_authenticity='unverified', coverage_complete=False, confidence='unqualified',
            external_actions_authorized=False, model_used=False, requires_analyst_review=True)
    if name == 'review_memory_dump_integrity':
        validate_document(document, document.get('case_id'))
        for fact in document['facts']:
            if fact['type'] == 'forensic_artifact':
                catalog_dfir_artifacts.validate_fact(fact)
        selected = [f for f in document['facts'] if f['type'] == 'forensic_artifact'
                    and f['data']['artifact_kind'] == 'memory_dump'
                    and f['data']['analysis'] == 'coordinate_memory_dump_analysis']
        scoped = dict(document, facts=selected)
        result = catalog_dfir_artifacts.evaluate('coordinate_memory_dump_analysis', scoped,
                                                  verified_refs=verified_refs)
        return dict(version='memory-dump-integrity-review-v1', skill=name,
            role=SKILLS[name], status=result['status'], supplied_fact_count=len(selected),
            reported_integrity_mismatch_count=result['status_counts'].get('reported_integrity_mismatch', 0),
            integrity_or_custody_findings=result['findings'],
            omitted_finding_count=result['omitted_finding_count'],
            artifact_bytes_inspected=False, source_authenticity='unverified',
            coverage_complete=False, confidence='unqualified', external_actions_authorized=False,
            model_used=False, requires_analyst_review=True)
    if name in {'review_malware_artifact_custody','review_memory_artifact_custody'}:
        validate_document(document, document.get('case_id'))
        from gabriel.identity.catalog_dfir_artifacts import validate_fact
        artifact_kind='malware' if name=='review_malware_artifact_custody' else 'memory_dump'
        version='malware-artifact-custody-review-v1' if artifact_kind=='malware' else 'memory-artifact-custody-review-v1'
        grouped={}
        selected=[]
        for index,fact in enumerate(document['facts'],1):
            if fact['type']!='forensic_artifact':
                continue
            validate_fact(fact)
            if fact['data']['artifact_kind']!=artifact_kind:
                continue
            ref='o'+str(index)
            selected.append((fact,ref))
            grouped.setdefault((fact['entity_id'],fact['data']['artifact_digest']),[]).append((fact,ref))
        findings=[]
        for rows in grouped.values():
            assertions={fact['data']['custody'] for fact,_ in rows}
            if 'complete' in assertions and 'gap' in assertions:
                status='conflicting_custody_assertions'
            elif 'gap' in assertions:
                status='reported_custody_gap'
            elif 'unknown' in assertions:
                status='custody_assertion_unknown'
            else:
                status='reported_custody_complete_unverified'
            findings.append(dict(status=status,references=[ref for _,ref in rows[:3]]))
        findings.sort(key=lambda row:(row['status']=='reported_custody_complete_unverified',row['references']))
        counts=Counter(row['status'] for row in findings)
        return dict(version=version,skill=name,role=SKILLS[name],
            status='review_required' if selected else 'no_applicable_role_facts',
            supplied_fact_count=len(selected),reported_artifact_count=len(grouped),
            status_counts=dict(sorted(counts.items())),findings=findings[:4],
            omitted_finding_count=max(0,len(findings)-4),artifact_bytes_inspected=False,
            source_authenticity='unverified',custody_independently_verified=False,
            coverage_complete=False,confidence='unqualified',external_actions_authorized=False,
            model_used=False,requires_analyst_review=True)
    if name=='review_memory_artifact_scope':
        validate_document(document,document.get('case_id'))
        from gabriel.identity.catalog_dfir_artifacts import validate_fact
        grouped={};selected=[]
        for index,fact in enumerate(document['facts'],1):
            if fact['type']!='forensic_artifact':continue
            validate_fact(fact)
            if fact['data']['artifact_kind']!='memory_dump':continue
            ref='o'+str(index);selected.append((fact,ref))
            grouped.setdefault((fact['entity_id'],fact['data']['artifact_digest']),[]).append((fact,ref))
        findings=[]
        for rows in grouped.values():
            states={fact['data']['state'] for fact,_ in rows}
            record_counts={fact['data']['record_count'] for fact,_ in rows}
            if 'present' in states and 'absent' in states:
                status='conflicting_artifact_state_assertions'
            elif len(record_counts)>1:
                status='conflicting_record_count_assertions'
            elif 'partial' in states:
                status='reported_partial_scope'
            elif 'unknown' in states:
                status='artifact_scope_unknown'
            elif 'present' in states:
                status='reported_artifact_present_scope_unverified'
            else:
                status='reported_artifact_absent_unverified'
            findings.append(dict(status=status,references=[ref for _,ref in rows[:3]]))
        findings.sort(key=lambda row:(row['status']=='reported_artifact_present_scope_unverified',row['references']))
        counts=Counter(row['status'] for row in findings)
        return dict(version='memory-artifact-scope-review-v1',skill=name,role=SKILLS[name],
            status='review_required' if selected else 'no_memory_artifact_facts',
            supplied_fact_count=len(selected),reported_artifact_count=len(grouped),
            status_counts=dict(sorted(counts.items())),findings=findings[:4],
            omitted_finding_count=max(0,len(findings)-4),scope_basis='reported_artifact_state_and_record_count_only',
            process_scope_established=False,coverage_complete=False,artifact_bytes_inspected=False,
            source_authenticity='unverified',confidence='unqualified',external_actions_authorized=False,
            model_used=False,requires_analyst_review=True)
    if name=='review_exploit_authorization_context':
        validate_document(document,document.get('case_id'))
        from gabriel.identity.catalog_dfir_artifacts import validate_fact
        grouped={};selected=[]
        for index,fact in enumerate(document['facts'],1):
            if fact['type']!='forensic_artifact':continue
            validate_fact(fact)
            if fact['data']['artifact_kind'] not in {'malware','memory_dump'}:continue
            ref='o'+str(index);selected.append((fact,ref))
            grouped.setdefault((fact['entity_id'],fact['data']['artifact_digest']),[]).append((fact,ref))
        findings=[]
        for rows in grouped.values():
            assertions={fact['data']['authorized'] for fact,_ in rows}
            if 'yes' in assertions and 'no' in assertions:
                status='conflicting_authorization_assertions'
            elif 'no' in assertions:
                status='reported_not_authorized'
            elif 'unknown' in assertions:
                status='authorization_assertion_unknown'
            else:
                status='reported_authorized_unverified'
            findings.append(dict(status=status,references=[ref for _,ref in rows[:3]]))
        findings.sort(key=lambda row:(row['status']=='reported_authorized_unverified',row['references']))
        counts=Counter(row['status'] for row in findings)
        return dict(version='exploit-authorization-context-review-v1',skill=name,role=SKILLS[name],
            status='review_required' if selected else 'no_applicable_role_facts',
            supplied_fact_count=len(selected),reported_artifact_count=len(grouped),
            status_counts=dict(sorted(counts.items())),findings=findings[:4],
            omitted_finding_count=max(0,len(findings)-4),source_authenticity='unverified',
            authorization_independently_verified=False,artifact_bytes_inspected=False,
            exploit_or_sample_executed=False,external_actions_authorized=False,
            model_used=False,confidence='unqualified',requires_analyst_review=True)
    if name == 'review_vulnerability_sla':
        return review_vulnerability_sla(document)
    if name == 'normalize_incident_timeline':
        return normalize_incident_timeline(document)
    if name == 'review_powershell_activity':
        return review_powershell_activity(document)
    if name == 'review_recovery_point':
        return review_recovery_point(document)
    if name == 'review_recovery_time':
        return review_recovery_time(document)
    if name == 'map_source_coverage':
        return map_source_coverage(document)
    case_id = document.get('case_id') if type(document) is dict else None
    validate_document(document, case_id)
    if name == 'analyze_false_negatives':
        return analyze_false_negatives(document)
    if name in METADATA_SKILLS:
        return review_detection_metadata(name, document)
    if name in FORMAT_NAMES:
        return evaluate_detection_source(name, document)
    if name == 'review_false_positive_fixtures':
        return review_false_positive_fixtures(document)
    if name == 'review_detection_fixture_divergence':
        return review_detection_fixture_divergence(document)
    if name == 'review_detection_engine_drift':
        return review_detection_engine_drift(document)
    rows=document['facts']
    asof=_at(document['as_of'])
    result=dict(
        version=VERSION,skill=name,role=SKILLS[name],
        status='insufficient_role_evidence',
        supplied_fact_count=len(rows),
        source_count=len({f['evidence_id'] for f in rows}),
        source_authenticity='unverified',
        evidence_independence='unestablished',
        source_clocks_verified=False,
        confidence='unqualified',
        incident_status='unknown',
        external_actions_authorized=False,
        model_used=False,
        requires_analyst_review=True,
    )
    if name=='prioritize_escalation_queue':
        alerts=[f for f in rows if f['type']=='alert']
        urgent=[f for f in alerts if f['data']['severity'] in ('critical','high') and f['data']['state']!='resolved']
        result.update(
            status='review_required' if alerts else 'no_alert_facts',
            reported_alert_count=len(alerts),
            unresolved_critical_count=sum(f['data']['severity']=='critical' for f in urgent),
            unresolved_high_count=sum(f['data']['severity']=='high' for f in urgent),
            unresolved_older_than_hour_count=sum((asof-_at(f['event_time'])).total_seconds()>=3600 for f in urgent),
            unknown_state_count=sum(f['data']['state']=='unknown' for f in alerts),
            suggested_queue='critical_first' if any(f['data']['severity']=='critical' for f in urgent)
              else 'high_first' if urgent else 'analyst_review',
            severity_mutation_performed=False,
            automatic_escalation_performed=False,
            suppressed_alert_count=0,
        )
    elif name=='review_incident_evidence_gaps':
        admissible={'activity','alert','identity','cloud'}
        selected=[f for f in rows if f['type'] in admissible]
        result.update(
            status='review_required' if selected else 'no_scoping_facts',
            relevant_fact_count=len(selected),
            missing_entity_reference_count=sum(f['entity_id'] is None for f in selected),
            represented_evidence_source_count=len({f['evidence_id'] for f in selected}),
            supplied_entity_alias_count=len({f['entity_id'] for f in selected if f['entity_id'] is not None}),
            represented_fact_types=sorted({f['type'] for f in selected}),
            unrepresented_fact_types=sorted(admissible-{f['type'] for f in selected}),
            entity_aliases_independently_resolved=False,
            scope_complete=False,
        )
    elif name=='review_privileged_access_changes':
        selected=[f for f in rows if f['type']=='identity']
        changes=[f for f in selected if f['data']['event'] in ('privilege_grant','mfa_disabled')]
        result.update(
            status='review_required' if selected else 'no_identity_facts',
            identity_assertion_count=len(selected),
            reported_sensitive_changes=len(changes),
            reported_sensitive_unauthorized=sum(f['data']['authorized']=='no' for f in changes),
            reported_sensitive_unknown_authority=sum(f['data']['authorized']=='unknown' for f in changes),
            reported_sensitive_authorized=sum(f['data']['authorized']=='yes' for f in changes),
            sensitive_change_older_than_hour_count=sum((asof-_at(f['event_time'])).total_seconds()>=3600 for f in changes),
            directory_or_pam_state_verified=False,
            account_modification_performed=False,
        )
    elif name=='analyze_response_dependencies':
        selected=[f for f in rows if f['type']=='response_check']
        labels=('target_binding','dependencies','recovery')
        states={key:Counter(f['data']['passed'] for f in selected if f['data']['check']==key) for key in labels}
        result.update(
            status='review_required' if selected else 'no_response_facts',
            supplied_response_check_count=len(selected),
            not_reported_checks=[key for key in labels if not states[key]],
            failed_checks_by_type={key:states[key]['no'] for key in labels},
            unknown_checks_by_type={key:states[key]['unknown'] for key in labels},
            incomplete_check_count=sum(states[key]['no']+states[key]['unknown'] for key in labels),
            target_binding_verified=False,
            rollback_test_verified=False,
            execution_ready=False,
            execution_performed=False,
        )
    elif name=='review_incident_closure_evidence':
        selected=[f for f in rows if f['type']=='recovery']
        labels=('restore','service_health','security_control')
        states={key:Counter((f['data']['result'],f['data']['baseline']) for f in selected if f['data']['check']==key) for key in labels}
        result.update(
            status='review_required' if selected else 'no_recovery_facts',
            supplied_recovery_checks=len(selected),
            missing_required_check_types=[key for key in labels if not states[key]],
            supplied_failed_count=sum(f['data']['result']=='fail' for f in selected),
            supplied_unknown_count=sum(f['data']['result']=='unknown' for f in selected),
            stale_or_unknown_baseline_count=sum(f['data']['baseline']!='current' for f in selected),
            reported_current_pass_check_types=[key for key in labels if states[key][('pass','current')]>0],
            independently_validated_recovery=False,
            incident_closure_authorized=False,
            incident_closed=False,
            memory_published=False,
        )
    return result
