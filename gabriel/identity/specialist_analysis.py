"""Bounded local specialist rules over explicitly supplied, untrusted typed facts.

These rules produce review work, never incident verdicts, permissions or external
effects. A caller must verify the referenced evidence and current case authority.
"""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import re
from uuid import UUID

from gabriel.identity.catalog_scope import SCOPE_LINK_SCHEMA
from gabriel.identity.catalog_cloud import CLOUD_STORAGE_ACCESS_SCHEMA, validate_cloud_storage_access
from gabriel.identity.catalog_exposure import VULNERABILITY_SLA_SCHEMA, validate_vulnerability_sla
from gabriel.identity.catalog_dfir_artifacts import (SCHEMAS as DFIR_ARTIFACT_SCHEMAS,
    ROLE_TYPES as DFIR_ARTIFACT_TYPES, validate_fact as validate_dfir_artifact_fact)
from gabriel.identity.catalog_exposure_cloud_extended import (SCHEMAS as EXPOSURE_CLOUD_SCHEMAS,
    ROLE_TYPES as EXPOSURE_CLOUD_TYPES, validate_fact as validate_exposure_cloud_fact)
from gabriel.identity.catalog_hardening import SCHEMAS as HARDENING_SCHEMAS, ROLE_TYPES as HARDENING_TYPES, validate_fact as validate_hardening_fact
from gabriel.identity.catalog_hunting import POWERSHELL_EXECUTION_SCHEMA
from gabriel.identity.catalog_intel_hunt import (SCHEMAS as INTEL_HUNT_SCHEMAS,
    ROLE_TYPES as INTEL_HUNT_TYPES, validate_fact as validate_intel_hunt_fact)
from gabriel.identity.catalog_intelligence import INTEL_LIFECYCLE_SCHEMA, validate_intel_lifecycle
from gabriel.identity.catalog_recovery import (RECOVERY_POINT_SCHEMA, RECOVERY_TIME_SCHEMA,
                                               validate_recovery_point, validate_recovery_time)
from gabriel.identity.catalog_response_recovery import (SCHEMAS as RESPONSE_RECOVERY_SCHEMAS,
    ROLE_TYPES as RESPONSE_RECOVERY_TYPES, validate_fact as validate_response_recovery_fact)
from gabriel.identity.catalog_scope_extended import (SCHEMAS as SCOPE_EXTENDED_SCHEMAS,
    ROLE_TYPES as SCOPE_EXTENDED_TYPES, validate_fact as validate_scope_extended_fact)
from gabriel.identity.catalog_telemetry import SOURCE_COVERAGE_SCHEMA, validate_source_coverage
from gabriel.identity.catalog_telemetry_triage import (SCHEMAS as TELEMETRY_TRIAGE_SCHEMAS,
    ROLE_TYPES as TELEMETRY_TRIAGE_TYPES, validate_fact as validate_telemetry_triage_fact)
from gabriel.identity.catalog_timeline import CLOCK_LIMIT_MS, TIMELINE_EVENT_SCHEMA, validate_timeline_event
from gabriel.identity.evidence_store import canonical
from gabriel.identity.service import InvalidIdentityInput

VERSION = 'specialist-rules-v1'
CONTRACT = 'specialist-analysis-v2'
SEVERITIES = {'informational', 'low', 'medium', 'high', 'critical'}
YES_NO = {'yes', 'no', 'unknown'}
SCHEMAS = {
    **HARDENING_SCHEMAS,
    **TELEMETRY_TRIAGE_SCHEMAS,
    **INTEL_HUNT_SCHEMAS,
    **EXPOSURE_CLOUD_SCHEMAS,
    **RESPONSE_RECOVERY_SCHEMAS,
    **DFIR_ARTIFACT_SCHEMAS,
    **SCOPE_EXTENDED_SCHEMAS,
    'coverage': {'state': {'available', 'stale', 'missing'}},
    'source_coverage': SOURCE_COVERAGE_SCHEMA,
    'alert': {'severity': SEVERITIES, 'state': {'open', 'resolved', 'unknown'}},
    'timeline_event': TIMELINE_EVENT_SCHEMA,
    'powershell_execution': POWERSHELL_EXECUTION_SCHEMA,
    'activity': {'category': {'authentication', 'process', 'network', 'file'},
                 'outcome': {'success', 'failure', 'blocked', 'observed', 'unknown'}, 'count': int},
    'intel_lifecycle': INTEL_LIFECYCLE_SCHEMA,
    'intelligence': {'match': bool, 'valid_until': 'time'},
    'artifact': {'integrity': {'match', 'mismatch', 'unknown'}, 'custody': {'complete', 'gap', 'unknown'}},
    'detection': {'cohort': {'malicious', 'benign', 'adversarial'}, 'matched': bool, 'expected_match': bool},
    'detection_trial': {'cohort': {'malicious', 'benign', 'adversarial'}, 'matched': bool, 'expected_match': bool,
                        'rule_digest': 'digest', 'engine_digest': 'digest', 'fixture_digest': 'digest'},
    'detection_spec': {'format': {'sigma', 'yara', 'kql', 'spl', 'eql', 'behavioral', 'correlation'},
                       'rule_digest': 'digest', 'parent_digest': 'digest', 'technique_id': 'technique',
                       'threshold': int, 'field_count': int, 'dependency_count': int, 'enabled': bool},
    'detection_benchmark': {'rule_digest': 'digest', 'engine_digest': 'digest',
                            'fixture_digest': 'digest', 'latency_ms': int, 'event_count': int},
    'detection_source': {'format': {'sigma', 'yara', 'kql', 'spl', 'eql', 'behavioral', 'correlation'},
                         'source': 'source', 'rule_digest': 'digest'},
    'detection_event': {'event_type': {'authentication', 'process', 'network', 'file'},
                        'outcome': {'success', 'failure', 'blocked', 'observed'}, 'count': int},
    'vulnerability_sla': VULNERABILITY_SLA_SCHEMA,
    'exposure': {'severity': SEVERITIES, 'reachable': YES_NO, 'mitigated': YES_NO},
    'identity': {'event': {'privilege_grant', 'session_revocation', 'mfa_disabled', 'login_failure', 'login_success'},
                 'authorized': YES_NO},
    'identity_account': {'kind': {'human', 'service', 'workload'}, 'enabled': bool,
                         'last_used': 'time', 'owner': {'active', 'inactive', 'unknown'},
                         'mfa': {'enforced', 'bypassed', 'unenrolled', 'unknown'}, 'privileged': bool},
    'identity_group_change': {'change': {'grant', 'revoke'}, 'approved': YES_NO,
                              'privileged': bool, 'membership_state': {'present', 'absent', 'unknown'}},
    'identity_location': {'latitude_millidegrees': int, 'longitude_millidegrees': int,
                          'login': {'success', 'failure'}},
    'directory_control': {'platform': {'active_directory', 'entra_id'},
                          'control': {'ldap_signing','legacy_auth','privileged_review','password_protection',
                                      'conditional_access','app_consent','mfa_registration'},
                          'state': {'enforced','gap','unknown'}, 'baseline': {'current','stale','unknown'}},
    'identity_workload': {'kind': {'service','workload'}, 'enabled': bool, 'owner': {'active','inactive','unknown'},
                          'last_rotated': 'time', 'interactive_login': bool, 'workload_bound': bool},
    'identity_policy': {'mode': {'enforced','report_only','disabled'}, 'scope': {'all','privileged','scoped','unknown'},
                        'requires_mfa': YES_NO, 'requires_healthy_device': YES_NO, 'exception': YES_NO},
    'identity_edge': {'target_id': 'uuid','grant': {'can_grant','can_assume','membership'},
                      'privileged_target': bool,'active': bool},
    'identity_permission': {'level': {'reader','writer','admin'}, 'needed': YES_NO, 'active': bool},
    'identity_oauth': {'scope': {'read','write','manage'},'consent': YES_NO,'publisher_verified': YES_NO,
                       'resource_scope': {'all','scoped','unknown'},'state': {'active','revoked'}},
    'identity_token': {'token_id': 'uuid','state': {'active','revoked','unknown'},
                       'audience': {'expected','unexpected','unknown'},'outcome': {'success','denied','unknown'}},
    'identity_session': {'session_id': 'uuid','device': {'known','new','unknown'},
                         'mfa': YES_NO,'outcome': {'success','denied'}},
    'identity_lifecycle': {'event': {'join','move','leave','grant','revoke'},
                           'approved': YES_NO,'state': {'active','inactive','unknown'}},
    'identity_federation': {'mode': {'active','inactive'},'metadata_signed': YES_NO,
                            'certificate': {'current','expired','unknown'},'endpoint_verified': YES_NO},
    'cloud_storage_access': CLOUD_STORAGE_ACCESS_SCHEMA,
    'scope_link': SCOPE_LINK_SCHEMA,
    'cloud': {'finding': {'public_access', 'privileged_workload', 'unsigned_component', 'policy_drift'},
              'state': {'present', 'absent', 'unknown'}, 'authorized': YES_NO},
    'response_check': {'check': {'target_binding', 'dependencies', 'recovery'}, 'passed': YES_NO},
    'recovery_point': RECOVERY_POINT_SCHEMA,
    'recovery_time': RECOVERY_TIME_SCHEMA,
    'recovery': {'check': {'restore', 'service_health', 'security_control'},
                 'result': {'pass', 'fail', 'unknown'}, 'baseline': {'current', 'stale', 'unknown'}},
}
ROLE_TYPES = {
    'telemetry_health': {'coverage', 'source_coverage'},
    'alert_triage': {'alert', 'activity'},
    'incident_scoping': {'activity', 'alert', 'identity', 'cloud', 'timeline_event', 'scope_link'},
    'threat_intelligence': {'intelligence', 'intel_lifecycle'},
    'threat_hunting': {'activity', 'identity', 'cloud', 'powershell_execution'},
    'dfir_evidence': {'artifact'},
    'detection_engineering': {'detection', 'detection_trial', 'detection_spec', 'detection_benchmark',
                              'detection_source', 'detection_event'},
    'exposure_vulnerability': {'exposure', 'vulnerability_sla'},
    'identity_access': {'identity', 'activity', 'identity_account', 'identity_group_change', 'identity_location',
                        'directory_control','identity_workload','identity_policy','identity_edge','identity_permission',
                        'identity_oauth','identity_token','identity_session','identity_lifecycle','identity_federation'},
    'cloud_supply_chain': {'cloud', 'cloud_storage_access'},
    'response_remediation': {'response_check'},
    'recovery_learning': {'recovery', 'recovery_point', 'recovery_time'},
    'malware_memory_exploit': {'forensic_artifact'},
}
for _role, _types in HARDENING_TYPES.items():
    ROLE_TYPES[_role] |= _types
for _role, _types in TELEMETRY_TRIAGE_TYPES.items():
    ROLE_TYPES[_role] |= _types
for _catalog_types in (INTEL_HUNT_TYPES, EXPOSURE_CLOUD_TYPES, RESPONSE_RECOVERY_TYPES,
                       DFIR_ARTIFACT_TYPES, SCOPE_EXTENDED_TYPES):
    for _role, _types in _catalog_types.items():
        ROLE_TYPES[_role] |= _types
NEXT_STEPS = {
    'telemetry_health': ['review_source_visibility'],
    'alert_triage': ['review_alert_context', 'review_benign_administration'],
    'incident_scoping': ['review_entity_binding', 'review_timeline'],
    'threat_intelligence': ['verify_intelligence_attribution', 'review_indicator_validity'],
    'threat_hunting': ['propose_existing_search', 'review_hunt_hypothesis'],
    'dfir_evidence': ['review_custody', 'verify_artifact_integrity'],
    'detection_engineering': ['review_detection_test_failures', 'prepare_local_detection_draft'],
    'exposure_vulnerability': ['verify_reachability', 'review_exposure_ownership'],
    'identity_access': ['review_identity_authorization', 'review_session_context'],
    'cloud_supply_chain': ['review_configuration_baseline', 'verify_component_provenance'],
    'response_remediation': ['prepare_local_response_proposal', 'request_exact_action_review'],
    'recovery_learning': ['review_recovery_validation', 'propose_reviewed_lesson'],
    'malware_memory_exploit': ['verify_artifact_scope', 'review_memory_artifact_findings'],
}
ALTERNATIVES = {
    'telemetry_health': 'Maintenance, logout or collection failure can explain missing coverage.',
    'alert_triage': 'Approved administration or a detector false positive can explain an alert.',
    'incident_scoping': 'Reused identifiers or forwarded duplicates can produce misleading associations.',
    'threat_intelligence': 'Shared infrastructure or an obsolete indicator can explain a reported match.',
    'threat_hunting': 'Approved testing or administration can produce the same activity categories.',
    'dfir_evidence': 'Collection or export errors can explain integrity and custody discrepancies.',
    'detection_engineering': 'A fixture, parser or rule-version mismatch can explain a failed test.',
    'exposure_vulnerability': 'Compensating controls or an outdated inventory can change reported exposure.',
    'identity_access': 'An approved role change, recovery or administrative session can explain the activity.',
    'cloud_supply_chain': 'Approved deployment changes or a stale baseline can explain configuration findings.',
    'response_remediation': 'Incomplete planning records can explain missing readiness checks.',
    'recovery_learning': 'A test-environment mismatch can explain recovery-validation failure.',
    'malware_memory_exploit': 'A benign tool, authorized test, or collection artifact can resemble malware behavior.',
}


def require(condition, code):
    if not condition:
        raise InvalidIdentityInput(code)


def uid(value):
    try:
        require(type(value) is str and str(UUID(value)) == value, 'invalid_specialist_fact_identifier')
    except (ValueError, AttributeError):
        raise InvalidIdentityInput('invalid_specialist_fact_identifier') from None
    return value


def at(value):
    try:
        require(type(value) is str and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z', value) is not None, 'invalid_specialist_fact_time')
        parsed = datetime.fromisoformat(value[:-1] + '+00:00')
        require(1970 <= parsed.year <= 2100 and parsed.utcoffset().total_seconds() == 0, 'invalid_specialist_fact_time')
        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError, AttributeError):
        raise InvalidIdentityInput('invalid_specialist_fact_time') from None


OPAQUE_FACT_FIELDS = {
    'identity_edge': {'target_id'},
    'identity_token': {'token_id'},
    'identity_session': {'session_id'},
    'cloud_storage_access': {'path_id', 'policy_digest'},
    'powershell_execution': {'process_instance_id'},
    'intel_lifecycle': {'feed_id'},
    'scope_link': {'target_entity'},
    'forensic_artifact': {'artifact_digest'},
    'malware_indicator_assertion': {'indicator_digest', 'source_digest'},
    'binary_analysis_coverage': {'artifact_digest', 'tool_run_digest'},
    'memory_analysis_coverage': {'artifact_digest', 'tool_run_digest'},
    'forensic_timeline_assertion': {'event_digest', 'related_event_digest', 'source_digest'},
    'forensic_tool_provenance': {'tool_digest', 'version_digest', 'input_digest', 'output_digest'},
    'reported_persistence_indicator': {'indicator_digest', 'source_digest'},
    'reported_injection_indicator': {'indicator_digest', 'source_digest'},
    'exploit_claim_assertion': {'claim_digest', 'source_digest'},
    'artifact_lookalike_assertion': {'indicator_digest', 'context_digest'},
    'artifact_source_gap': {'source_digest'},
    'artifact_review_reconciliation': {'left_assertion_digest', 'right_assertion_digest'},
    'scope_relation_v2': {'target_entity'},
    'intelligence_assertion': {'assessment_id'},
    'hunt_observation': {'observation_id', 'correlation_id'},
    'vulnerability_risk': {'finding_id'},
    'asset_exposure': {'asset_id'},
    'service_binding': {'vulnerability_id', 'service_id'},
    'attack_path': {'path_id'},
    'response_plan': {'plan_id'},
    'change_impact': {'change_id'},
    'service_continuity': {'service_id'},
    'response_authorization': {'action_id', 'scope_digest'},
    'response_escalation': {'escalation_id'},
    'recovery_readiness': {'plan_digest'},
    'backup_assurance': {'backup_id'},
    'recovery_validation': {'recovery_id'},
    'learning_finding': {'finding_id'},
    'recovery_dependency': {'dependency_id'},
    'residual_risk': {'risk_id'},
    'response_milestone': {'milestone_id'},
    'cloud_audit_window': {'stream_id'},
    'remediation_validation': {'remediation_digest'},
    'response_rollback': {'action_id', 'plan_digest'},
    'vulnerability_exception': {'exception_id', 'policy_digest'},
    'control_trial': {'control_digest'},
    'software_lifecycle': {'component_digest'},
    'cloud_rbac_grant': {'grant_id'},
    'cloud_network_rule': {'rule_id'},
    'containment_effectiveness': {'action_id'},
    'post_remediation': {'action_id', 'action_digest'},
    'patch_state': {'patch_digest'},
}


def fact_data_for_model(fact):
    data = fact['data']
    kind = fact['type']
    if kind == 'identity_location':
        return {'login': data['login'], 'location_supplied': True}
    if kind in {'detection_trial', 'detection_spec', 'detection_benchmark', 'detection_source'}:
        if kind != 'detection_trial':
            return {'metadata_type': kind, 'metadata_only': True}
        return {key: data[key] for key in ('cohort', 'matched', 'expected_match')}
    hidden = OPAQUE_FACT_FIELDS.get(kind, set())
    if not hidden:
        return data
    public = {key: value for key, value in data.items() if key not in hidden}
    public['opaque_identifiers_supplied'] = sum(key in data for key in hidden)
    return public


def validate_document(document, case_id):
    require(type(document) is dict and set(document) == {'version', 'case_id', 'as_of', 'facts'}
            and document['version'] == 'specialist-facts-v1', 'invalid_specialist_facts')
    require(uid(document['case_id']) == str(case_id), 'specialist_fact_case_mismatch')
    as_of = at(document['as_of'])
    facts = document['facts']
    require(type(facts) is list and 1 <= len(facts) <= 128, 'specialist_fact_limit')
    require(len(canonical(document)) <= 65536, 'specialist_fact_limit')
    seen = set()
    for fact in facts:
        require(type(fact) is dict and set(fact) == {'id', 'type', 'evidence_id', 'evidence_digest', 'entity_id', 'event_time', 'data'},
                'invalid_specialist_fact')
        fid = uid(fact['id'])
        require(fid not in seen, 'duplicate_specialist_fact')
        seen.add(fid)
        uid(fact['evidence_id'])
        if fact['entity_id'] is not None:
            uid(fact['entity_id'])
        value = fact['evidence_digest']
        require(type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value), 'invalid_specialist_fact_digest')
        event_time = at(fact['event_time'])
        kind = fact['type']
        require(type(kind) is str and kind in SCHEMAS, 'unknown_specialist_fact_type')
        if kind != 'timeline_event':
            require(event_time <= as_of, 'specialist_fact_after_snapshot')
        data, schema = fact['data'], SCHEMAS[kind]
        require(type(data) is dict and set(data) == set(schema), 'invalid_specialist_fact_fields')
        for key, allowed in schema.items():
            item = data[key]
            if allowed is bool:
                require(type(item) is bool, 'invalid_specialist_fact_value')
            elif allowed is int:
                if kind == 'identity_location':
                    limit = 90000 if key == 'latitude_millidegrees' else 180000
                    require(type(item) is int and -limit <= item <= limit, 'invalid_specialist_fact_value')
                elif kind == 'detection_spec' and key in {'field_count', 'dependency_count'}:
                    require(type(item) is int and 0 <= item <= 1000000, 'invalid_specialist_fact_value')
                else:
                    require(type(item) is int and 1 <= item <= 1000000, 'invalid_specialist_fact_value')
            elif allowed == 'time':
                at(item)
            elif allowed == 'recovery_objective_seconds':
                require(type(item) is int and 0 <= item <= 31_536_000, 'invalid_recovery_objective')
            elif allowed == 'nullable_clock_ms':
                require(item is None or type(item) is int and abs(item) <= CLOCK_LIMIT_MS,
                        'invalid_timeline_clock_bounds')
            elif allowed == 'uuid':
                uid(item)
            elif allowed == 'zero_to_million':
                require(type(item) is int and 0 <= item <= 1000000, 'invalid_specialist_fact_value')
            elif allowed == 'zero_to_billion':
                require(type(item) is int and 0 <= item <= 1000000000, 'invalid_specialist_fact_value')
            elif allowed == 'positive_week_seconds':
                require(type(item) is int and 1 <= item <= 604800, 'invalid_specialist_fact_value')
            elif allowed == 'digest':
                require(type(item) is str and re.fullmatch(r'[a-f0-9]{64}', item) is not None,
                        'invalid_specialist_fact_digest')
            elif allowed == 'technique':
                require(type(item) is str and re.fullmatch(r'T\d{4}(?:\.\d{3})?', item) is not None,
                        'invalid_detection_technique_id')
            elif allowed == 'source':
                require(type(item) is str and 1 <= len(item.encode('utf-8')) <= 2048
                        and all(c == '\n' or 32 <= ord(c) <= 126 for c in item),
                        'invalid_detection_source')
            else:
                require(type(item) is str and item in allowed, 'invalid_specialist_fact_value')
        if kind == 'detection_source':
            require(sha256(data['source'].encode('utf-8')).hexdigest() == data['rule_digest'],
                    'detection_source_digest_mismatch')
        if kind == 'scope_link':
            require(fact['entity_id'] is not None, 'scope_link_source_required')
        if kind == 'cloud_storage_access':
            validate_cloud_storage_access(fact)
        if kind == 'intel_lifecycle':
            validate_intel_lifecycle(fact, as_of)
        if kind == 'vulnerability_sla':
            validate_vulnerability_sla(fact)
        if kind in HARDENING_SCHEMAS:
            validate_hardening_fact(fact)
        if kind in TELEMETRY_TRIAGE_SCHEMAS:
            validate_telemetry_triage_fact(fact)
        if kind in INTEL_HUNT_SCHEMAS:
            validate_intel_hunt_fact(fact)
        if kind in EXPOSURE_CLOUD_SCHEMAS:
            validate_exposure_cloud_fact(fact)
        if kind in RESPONSE_RECOVERY_SCHEMAS:
            validate_response_recovery_fact(fact)
        if kind in DFIR_ARTIFACT_SCHEMAS:
            validate_dfir_artifact_fact(fact)
        if kind in SCOPE_EXTENDED_SCHEMAS:
            validate_scope_extended_fact(fact)
        if kind == 'powershell_execution':
            require(fact['entity_id'] is not None, 'powershell_host_alias_required')
        if kind == 'timeline_event':
            validate_timeline_event(fact, as_of)
        if kind == 'recovery_point':
            validate_recovery_point(fact)
        if kind == 'recovery_time':
            validate_recovery_time(fact)
        if kind == 'source_coverage':
            validate_source_coverage(fact)
        if kind == 'identity_account':
            require(at(data['last_used']) <= as_of, 'specialist_fact_after_snapshot')
        if kind == 'identity_workload':
            require(at(data['last_rotated']) <= as_of, 'specialist_fact_after_snapshot')
        if kind == 'directory_control':
            allowed={'active_directory': {'ldap_signing','legacy_auth','privileged_review','password_protection'},
                     'entra_id': {'legacy_auth','conditional_access','app_consent','mfa_registration'}}
            require(data['control'] in allowed[data['platform']], 'invalid_directory_control')
    require(len({fact['evidence_id'] for fact in facts}) <= 32, 'specialist_fact_source_limit')
    return document


# Only compare explicit opposing claims on the same scoped assertion. Unknown
# values, unrelated subjects and successive snapshots cannot refute one another.
_OPPOSITES = {
    'authorized': ('yes', 'no'), 'approved': ('yes', 'no'),
    'matched': (True, False), 'integrity': ('match', 'mismatch'),
    'custody': ('complete', 'gap'), 'mitigated': ('yes', 'no'),
    'reachable': ('yes', 'no'), 'result': ('pass', 'fail'),
    'decision': ('approved', 'denied'), 'assertion': ('matched', 'disputes'),
}
_ASSERTIONS = {
    'triage_signal': ('authorized',), 'cloud_posture': ('authorized',),
    'detection': ('matched',), 'detection_trial': ('matched',),
    'artifact': ('integrity', 'custody'), 'exposure': ('mitigated', 'reachable'),
    'identity_group_change': ('approved',), 'identity': ('authorized',),
    'forensic_artifact': ('integrity', 'custody', 'authorized'),
    'recovery': ('result',), 'response_authorization': ('decision',),
    'telemetry_metric': ('authorized',), 'hunt_observation': ('authorized',),
    'intelligence_assertion': ('assertion',),
}


def _opposing_sources(facts):
    groups = {}
    for fact in facts:
        kind, data = fact['type'], fact['data']
        if not fact['entity_id'] or kind not in _ASSERTIONS:
            continue
        fields = _ASSERTIONS[kind]
        scope = canonical({k: v for k, v in data.items() if k not in fields})
        for field in fields:
            if data[field] not in _OPPOSITES[field]:
                continue
            key = kind, field, fact['entity_id'], at(fact['event_time']), scope
            sides = groups.setdefault(key, ({}, {}))
            side = _OPPOSITES[field].index(data[field])
            sides[side][fact['evidence_id']] = fact
    for key, (left, right) in sorted(groups.items()):
        if not left or not right:
            continue
        # Cite a distinct witness on each side, even when a source repeats.
        for a in sorted(left):
            b = next((ref for ref in sorted(right) if ref != a), None)
            if b is not None:
                kind, field = key[:2]
                yield (f'Conflicting {kind} reports for {field} on the same entity at the same time. '
                       'Reconcile both sources before relying on this assertion.', [left[a], right[b]])
                break


def analyze(role, document, input_ref):
    """Summarize typed assertions without treating supplied records as source truth."""
    require(type(role) is str and role in ROLE_TYPES, 'unknown_specialist_role')
    require(type(document) is dict, 'invalid_specialist_facts')
    validate_document(document, document.get('case_id'))
    selected = [fact for fact in document['facts'] if fact['type'] in ROLE_TYPES[role]]
    observations, hypotheses, contradictions = [], [], []
    urgent = False

    def claim(target, statement, rows):
        refs = sorted({'evidence/' + row['evidence_id'] for row in rows}) or [input_ref]
        target.append(dict(statement=statement, references=refs, source_verified=False))

    def note(statement, rows=selected):
        claim(observations, statement, rows)

    def concern(statement, rows):
        nonlocal urgent
        if rows:
            urgent = True
            claim(hypotheses, statement, rows)

    def of(kind):
        return [row for row in selected if row['type'] == kind]

    if role == 'telemetry_health':
        counts = Counter(row['data']['state'] for row in selected)
        note(f"Reported coverage: {counts['available']} available, {counts['stale']} stale, {counts['missing']} missing.")
    elif role == 'alert_triage':
        alerts = of('alert')
        unresolved = [r for r in alerts if r['data']['state'] != 'resolved' and r['data']['severity'] in {'high', 'critical'}]
        note(f'Reported alerts: {len(alerts)}; unresolved high/critical: {len(unresolved)}.', alerts)
        concern('Reported high/critical alert severity warrants prompt analyst review; compromise is unestablished.', unresolved)
    elif role == 'incident_scoping':
        entities = {r['entity_id'] for r in selected if r['entity_id'] is not None}
        ordered = sorted((r for r in selected if r['type'] != 'timeline_event'),
                         key=lambda r: (at(r['event_time']), r['id']))
        note(f'Reported scope: {len(entities)} supplied entity keys across {len(selected)} facts; keys do not verify identity.')
        if ordered:
            note('Reported event interval: ' + ordered[0]['event_time'] + ' to ' + ordered[-1]['event_time'] + '.', [ordered[0], ordered[-1]])
        if timeline := of('timeline_event'):
            note('Review supplied source clock bounds before ordering timeline events.', timeline)
    elif role == 'threat_intelligence':
        matches = [r for r in of('intelligence') if r['data']['match']]
        current = [r for r in matches if at(r['data']['valid_until']) > at(document['as_of'])]
        note(f'Reported indicator matches: {len(matches)}; within supplied validity interval: {len(current)}. Attribution is unverified.')
        concern('A reported current indicator match warrants contextual verification; it does not establish malicious activity.', current)
        if lifecycle := of('intel_lifecycle'):
            note('Review supplied indicator versions for expiry, revocation and conflicts.', lifecycle)
    elif role == 'threat_hunting':
        categories = {r['data']['category'] for r in of('activity')}
        note(f'Reported activity categories: {len(categories)}. Existing search capabilities must be admitted separately.')
        if selected:
            claim(hypotheses, 'Test whether the supplied activity has an approved administrative explanation using an existing scoped search.', selected)
    elif role == 'dfir_evidence':
        bad = [r for r in selected if r['data']['integrity'] == 'mismatch' or r['data']['custody'] == 'gap']
        note(f'Reported artifact checks: {len(selected)}; integrity/custody discrepancies: {len(bad)}.')
        concern('Reported artifact discrepancies require collection and custody review before reliance.', bad)
    elif role == 'malware_memory_exploit':
        artifacts = [r for r in of('forensic_artifact') if r['data']['artifact_kind'] in {'malware', 'memory_dump'}]
        mismatches = [r for r in artifacts if r['data']['integrity'] == 'mismatch' or r['data']['custody'] == 'gap']
        note(f'Reported malware or memory artifacts: {len(artifacts)}; integrity or custody discrepancies: {len(mismatches)}. No exploit was executed.')
        concern('Review reported malware or memory artifact discrepancies before interpreting any behavior.', mismatches)
        if artifacts and not mismatches:
            claim(hypotheses, 'Review supplied malware or memory artifact assertions for a benign explanation; no independent binary or memory analysis was performed.', artifacts)
    elif role == 'detection_engineering':
        legacy_tests = of('detection')
        failed = [r for r in legacy_tests if r['data']['matched'] != r['data']['expected_match']]
        missed = [r for r in failed if r['data']['expected_match']]
        false = [r for r in failed if not r['data']['expected_match']]
        note(f'Supplied detection-test records: {len(legacy_tests)}; expected matches missed: {len(missed)}; unexpected matches: {len(false)}.', legacy_tests)
        if versioned_trials := of('detection_trial'):
            note('Review supplied versioned fixture trials using false-negative analysis.', versioned_trials)
        if failed:
            claim(contradictions, 'Supplied observed and expected detection outcomes disagree; this does not qualify the rule.', failed)
    elif role == 'exposure_vulnerability':
        exposures = of('exposure')
        high = [r for r in exposures if r['data']['severity'] in {'high', 'critical'} and r['data']['reachable'] == 'yes' and r['data']['mitigated'] != 'yes']
        note(f'Reported exposure records: {len(exposures)}; high/critical, reportedly reachable and not confirmed mitigated: {len(high)}.', exposures)
        concern('Review reported reachable high/critical exposures; vulnerability is not evidence of exploitation.', high)
        if deadlines := of('vulnerability_sla'):
            note('Review supplied finding dates and remediation deadlines.', deadlines)
    elif role == 'identity_access':
        changes = [r for r in of('identity') if r['data']['event'] in {'privilege_grant', 'mfa_disabled'} and r['data']['authorized'] != 'yes']
        failures = sum(r['data']['count'] for r in of('activity') if r['data']['category'] == 'authentication' and r['data']['outcome'] == 'failure')
        note(f'Reported sensitive identity changes lacking confirmed authorization: {len(changes)}; supplied authentication-failure counts total: {failures}. Counts may overlap.')
        concern('Verify authorization for reported privilege or MFA changes and investigate session context.', changes)
    elif role == 'cloud_supply_chain':
        cloud_facts = of('cloud')
        findings = [r for r in cloud_facts if r['data']['state'] == 'present' and r['data']['authorized'] != 'yes']
        note(f'Reported cloud/component checks: {len(cloud_facts)}; present findings lacking confirmed authorization: {len(findings)}.', cloud_facts)
        concern('Review reported cloud or component findings against the approved deployment baseline.', findings)
        if storage_paths := of('cloud_storage_access'):
            note('Review supplied cloud storage access paths and external grants.', storage_paths)
    elif role == 'response_remediation':
        checks = of('response_check')
        required = SCHEMAS['response_check']['check']
        complete = ({r['data']['check'] for r in checks} == required
                    and all(r['data']['passed'] == 'yes' for r in checks))
        note('Reported planning checks are ' + ('complete' if complete else 'incomplete or contradictory')
             + '; exact-action authorization is not assessed or granted.', checks)
        supporting = [r for r in selected if r['type'] != 'response_check']
        if supporting:
            note('Review the additional response records separately. They do not satisfy planning checks.', supporting)
        for check in sorted(required):
            rows = [r for r in checks if r['data']['check'] == check]
            if len({r['data']['passed'] for r in rows}) > 1:
                claim(contradictions, 'Reported readiness checks disagree for ' + check + '.', rows)
    elif role == 'recovery_learning':
        checks = of('recovery')
        failed = [r for r in checks if r['data']['result'] == 'fail']
        current = {r['data']['check'] for r in checks if r['data']['result'] == 'pass' and r['data']['baseline'] == 'current'}
        note(f'Reported recovery checks: {len(checks)}; failures: {len(failed)}; distinct passing checks against supplied current baselines: {len(current)}. Recovery acceptance is unestablished.', checks)
        concern('Reported recovery-validation failures require review before accepting recovery.', failed)

        if points := of('recovery_point'):
            note('Review supplied restored data points against the recovery objective.', points)
        if recovery_times := of('recovery_time'):
            note('Review supplied service restoration times against the recovery objective.', recovery_times)
    uncertainty = ['Supplied facts and entity keys are unverified assertions; byte integrity does not establish source truth.',
                   'Coverage is partial and historical at the supplied snapshot time; no clean-environment conclusion is supported.',
                   'Adapter semantics and specialist decision quality require independent acceptance.',
                   'Repeated supplied records are not independent corroboration; reported counts may overlap.']
    for statement, witnesses in _opposing_sources(selected):
        if len(contradictions) >= 32:
            uncertainty.append('Additional conflicts exceed the summary limit. Review the underlying records.')
            break
        claim(contradictions, statement, witnesses)
    if not selected:
        uncertainty.append('No facts relevant to this specialist were supplied; the role abstains from assessment.')
    gaps = [r for r in document['facts'] if (r['type'] == 'coverage' or
            role == 'telemetry_health' and r['type'] == 'source_coverage') and r['data']['state'] != 'available']
    if gaps:
        uncertainty.append('The supplied packet reports stale or missing collection; absent observations cannot exclude activity.')
        claim(observations, 'Reported stale or missing coverage affects interpretation.', gaps)
    urgency = 'urgent_review' if urgent else 'visibility_gap' if gaps or not selected else 'review'
    return dict(schema_version=2, purpose='specialist-result-v2', contract_version=CONTRACT, role=role,
        observations=observations, hypotheses=hypotheses, contradictions=contradictions,
        alternatives=[dict(statement=ALTERNATIVES[role], references=[input_ref], source_verified=False)],
        uncertainty=uncertainty, next_steps=NEXT_STEPS[role], coverage='partial',
        incident_assessment='bounded_rule_review' if selected else 'abstained', attack_status='unknown',
        urgency=urgency, confidence='unqualified', external_actions_authorized=False,
        execution=dict(engine=VERSION, provider=None, model=None, prompt_version=None, playbook_version=VERSION,
                       tools=[dict(name='typed_fact_rules', version=VERSION)], model_cost_usd='0', elapsed_ms=0))
