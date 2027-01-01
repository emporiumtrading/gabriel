"""Role-bound tool catalog, packaged skills and checked local evidence execution."""
import base64
from datetime import datetime
from functools import lru_cache
from hashlib import sha256
import http.client
import json
import math
import os
from pathlib import Path
import ssl

from gabriel.identity.evidence_store import canonical
from gabriel.identity.catalog_dfir_artifacts import SKILLS as DFIR_ARTIFACT_SKILLS
from gabriel.identity.catalog_exposure_cloud_extended import SKILLS as EXPOSURE_CLOUD_SKILLS
from gabriel.identity.catalog_hardening import SKILLS as HARDENING_SKILLS
from gabriel.identity.catalog_identity import SKILLS as IDENTITY_SKILLS
from gabriel.identity.catalog_intel_hunt import SKILLS as INTEL_HUNT_SKILLS
from gabriel.identity.catalog_response_recovery import SKILLS as RESPONSE_RECOVERY_SKILLS
from gabriel.identity.catalog_scope_extended import SKILLS as SCOPE_EXTENDED_SKILLS
from gabriel.identity.catalog_skills import SKILLS as CATALOG_SKILLS
from gabriel.identity.catalog_telemetry_triage import SKILLS as TELEMETRY_TRIAGE_SKILLS
from gabriel.identity.grounded_skills import SKILL_NAMES as GROUNDED_SKILLS, evaluate as grounded_evaluate
from gabriel.identity.model_evaluation import digest
from gabriel.identity.service import AccessDenied,IdentityError,_audit,connection,identifier
from gabriel.identity.specialist_analysis import ROLE_TYPES,analyze
from gabriel.identity.specialist_contracts import ROLES,role_name

VERSION='gabriel-investigation-toolkit-v4'
SKILLS=Path(__file__).with_name('investigation_skills')
REMOTE={'scan_artifacts','inspect_packets','inspect_logs'}
MAX_MCP_READS=2
MAX_MCP_RESULT_BYTES=512
CATALOG_RUNTIME_GUIDANCE=('Catalog tools use case-bound typed facts. Source, clock, entity, baseline and authorization are unverified. No external actions; analyst review required.')
EXTRA={
    'telemetry_health':('correlate_events','inspect_logs','assess_visibility_gaps','map_source_coverage')+tuple(name for name,role in TELEMETRY_TRIAGE_SKILLS.items() if role=='telemetry_health'),
    'alert_triage':('inspect_logs','correlate_events','scan_artifacts','find_duplicate_facts','prioritize_escalation_queue')+tuple(name for name,role in TELEMETRY_TRIAGE_SKILLS.items() if role=='alert_triage'),
    'incident_scoping':('correlate_events','inspect_logs','inspect_packets','find_duplicate_facts','cross_check_timeline','review_incident_evidence_gaps','normalize_incident_timeline',
        'correlate_system_events','map_asset_relationships','review_process_parentage','reconstruct_reported_remote_paths')+tuple(SCOPE_EXTENDED_SKILLS),
    'threat_intelligence':('scan_artifacts','inspect_packets','review_indicator_freshness','review_intelligence_lifecycle')+tuple(name for name,role in INTEL_HUNT_SKILLS.items() if role=='threat_intelligence'),
    'threat_hunting':('inspect_logs','scan_artifacts','inspect_packets','summarize_hunt_hypotheses','review_powershell_activity')+tuple(name for name,role in INTEL_HUNT_SKILLS.items() if role=='threat_hunting'),
    'dfir_evidence':('scan_artifacts','inspect_packets','audit_provenance','cross_check_timeline','validate_evidence_provenance')+tuple(name for name, owner in DFIR_ARTIFACT_SKILLS.items() if owner == 'dfir_evidence'),
    'detection_engineering':('scan_artifacts','inspect_logs','review_detection_regression','analyze_false_negatives',
        'map_attack_coverage','validate_sigma_subset','compile_yara_rule','validate_kql_subset','validate_spl_subset','validate_eql_subset','evaluate_behavioral_rule','evaluate_correlation_rule','review_detection_as_code','review_detection_fixture_divergence','review_detection_optimization','review_false_positive_fixtures','review_detection_thresholds','map_detection_dependencies','map_adversary_emulation','review_detection_engine_drift','audit_detection_versions','benchmark_detection_performance','prioritize_detection_gaps'),
    'exposure_vulnerability':('assess_exposure','review_exposure_context','review_vulnerability_sla')+tuple(name for name,role in HARDENING_SKILLS.items() if role=='exposure_vulnerability')+tuple(name for name,role in EXPOSURE_CLOUD_SKILLS.items() if role=='exposure_vulnerability'),
    'identity_access':('inspect_logs','correlate_events','find_duplicate_facts','review_privileged_access_changes')+tuple(IDENTITY_SKILLS),
    'cloud_supply_chain':('scan_artifacts','correlate_events','review_cloud_change_assertions','assess_cloud_storage_exposure')+tuple(name for name,role in HARDENING_SKILLS.items() if role=='cloud_supply_chain')+tuple(name for name,role in EXPOSURE_CLOUD_SKILLS.items() if role=='cloud_supply_chain'),
    'response_remediation':('assess_exposure','correlate_events','review_response_dependencies','analyze_response_dependencies')+tuple(name for name,role in HARDENING_SKILLS.items() if role=='response_remediation')+tuple(name for name,role in RESPONSE_RECOVERY_SKILLS.items() if role=='response_remediation'),
    'recovery_learning':('correlate_events','review_recovery_baselines','review_incident_closure_evidence','review_recovery_point','review_recovery_time')+tuple(name for name,role in RESPONSE_RECOVERY_SKILLS.items() if role=='recovery_learning'),
    'malware_memory_exploit':('review_malware_memory_artifacts','review_memory_dump_integrity','review_malware_artifact_custody','review_memory_artifact_custody','review_memory_artifact_scope','review_exploit_authorization_context','review_reported_malware_indicators','review_binary_analysis_coverage','review_memory_analysis_coverage','review_malware_timeline_assertions','review_memory_timeline_assertions','review_malware_tool_provenance','review_memory_tool_provenance','review_reported_persistence_indicators','review_reported_injection_indicators','review_exploit_claim_provenance','review_malware_benign_lookalikes','review_memory_benign_lookalikes','review_artifact_source_gaps','review_artifact_review_reconciliation','audit_provenance','scan_artifacts'),
}
TOOLS={r:('verify_sources','review_rules','review_memory')+(() if r=='recovery_learning' else ('inspect_timeline',))+('inspect_toolkit','read_mcp_context')+EXTRA[r] for r in ROLES}
CATALOG={
    'verify_sources':('Gabriel','MIT','Check stored evidence integrity; this does not authenticate its origin.'),
    'review_rules':('Gabriel','MIT','Apply role-specific rules when supplied facts need prioritization.'),
    'inspect_timeline':('Gabriel','MIT','Inspect supplied event times; never assume clocks are verified.'),
    'review_memory':('Gabriel','MIT','Compare approved typed historical assertions; free text and performance-test memory stay excluded.'),
    'inspect_toolkit':('Gabriel','MIT','Check installed tool versions and skills when a capability is missing.'),
    'read_mcp_context':('Gabriel','MIT','Read administrator-approved fixed MCP context templates; external data remains unverified and read-only.'),
    'correlate_events':('Gabriel','MIT','Group supplied facts by entity and outcome; overlapping counts are not unique events.'),
    'assess_exposure':('Gabriel','MIT','Prioritize reachable unmitigated high/critical exposures independently of exploitation.'),
    'scan_artifacts':('yara-python','Apache-2.0 AND BSD-3-Clause','Match eight reviewed behavioral text rules on source files; no match never proves clean.'),
    'inspect_packets':('dpkt','BSD-3-Clause','Summarize Ethernet PCAP/PCAPNG source envelopes; packet patterns are hypotheses.'),
    'inspect_logs':('Python','PSF-2.0','Correlate normalized JSONL source logs for failure bursts and later successes.'),
    'audit_provenance':('Gabriel','MIT','Audit integrity/custody assertions from verified source-linked facts without asserting authentic origin.'),
    'find_duplicate_facts':('Gabriel','MIT','Identify same-source identical fact repeat candidates without deleting evidence or claiming event-level deduplication.'),
    'cross_check_timeline':('Gabriel','MIT','Compare bounded event-time windows across supplied evidence sources without assuming clock sync or causality.'),
    'assess_visibility_gaps':('Gabriel','MIT','Summarize typed missing/stale coverage and reject conclusions from an unobserved period.'),
    'review_detection_regression':('Gabriel','MIT','Compare supplied expected and observed detection-test outcomes; do not assert versioned regression without baseline.'),
    'review_indicator_freshness':('Gabriel','MIT','Flag expired supplied indicator matches without assuming independent IOC validity or actor attribution.'),
    'summarize_hunt_hypotheses':('Gabriel','MIT','Count supplied authentication, identity and cloud hunt signals; require benign review before conclusions.'),
    'review_exposure_context':('Gabriel','MIT','Prioritize supplied unmitigated reachable exposures without asserting exploitation or current inventory.'),
    'review_cloud_change_assertions':('Gabriel','MIT','Summarize reported cloud and supply-chain changes and authorization uncertainty; no cloud modifications.'),
    'review_response_dependencies':('Gabriel','MIT','Identify incomplete response readiness checks; never contain or remediate without human authorization.'),
    'review_recovery_baselines':('Gabriel','MIT','Compare reported recovery checks against stated baselines; never claim verified recovery.'),
    'assess_cloud_storage_exposure':('Gabriel','MIT','Review reported external cloud-storage grants, reachability and controls.'),
    'review_intelligence_lifecycle':('Gabriel','MIT','Review supplied indicator versions, expiry, revocation and conflicts.'),
    'review_vulnerability_sla':('Gabriel','MIT','Review supplied finding ages, remediation deadlines and lifecycle conflicts.'),
    'normalize_incident_timeline':('Gabriel','MIT','Apply reported clock offsets and compare bounded incident intervals.'),
    'review_powershell_activity':('Gabriel','MIT','Review reported PowerShell execution indicators with case-bound approvals.'),
    'review_recovery_time':('Gabriel','MIT','Compare reported service recovery duration with the supplied objective.'),
    'review_recovery_point':('Gabriel','MIT','Compare restored data age with the supplied recovery point objective.'),
    'map_source_coverage':('Gabriel','MIT','Map supplied source coverage windows and report gaps or conflicts.'),
    'validate_evidence_provenance':('Gabriel','MIT','Review locally verified artifact provenance and conflicting assertions.'),
    'analyze_false_negatives':('Gabriel','MIT','Review supplied versioned detection fixtures for missed expected matches.'),
    'map_attack_coverage':('Gabriel','MIT','Review bounded detection 01 facts; no live engine action.'),
    'validate_sigma_subset':('Gabriel','MIT','Review bounded detection 02 facts; no live engine action.'),
    'compile_yara_rule':('Gabriel','MIT','Review bounded detection 03 facts; no live engine action.'),
    'validate_kql_subset':('Gabriel','MIT','Review bounded detection 04 facts; no live engine action.'),
    'validate_spl_subset':('Gabriel','MIT','Review bounded detection 05 facts; no live engine action.'),
    'validate_eql_subset':('Gabriel','MIT','Review bounded detection 06 facts; no live engine action.'),
    'evaluate_behavioral_rule':('Gabriel','MIT','Review bounded detection 07 facts; no live engine action.'),
    'evaluate_correlation_rule':('Gabriel','MIT','Review bounded detection 08 facts; no live engine action.'),
    'review_detection_as_code':('Gabriel','MIT','Review bounded detection 09 facts; no live engine action.'),
    'review_detection_fixture_divergence':('Gabriel','MIT','Review bounded detection 10 facts; no live engine action.'),
    'review_detection_optimization':('Gabriel','MIT','Review bounded detection 11 facts; no live engine action.'),
    'review_false_positive_fixtures':('Gabriel','MIT','Review bounded detection 13 facts; no live engine action.'),
    'review_detection_thresholds':('Gabriel','MIT','Review bounded detection 14 facts; no live engine action.'),
    'map_detection_dependencies':('Gabriel','MIT','Review bounded detection 15 facts; no live engine action.'),
    'map_adversary_emulation':('Gabriel','MIT','Review bounded detection 16 facts; no live engine action.'),
    'review_detection_engine_drift':('Gabriel','MIT','Review bounded detection 17 facts; no live engine action.'),
    'audit_detection_versions':('Gabriel','MIT','Review bounded detection 18 facts; no live engine action.'),
    'benchmark_detection_performance':('Gabriel','MIT','Review bounded detection 19 facts; no live engine action.'),
    'prioritize_detection_gaps':('Gabriel','MIT','Review bounded detection 20 facts; no live engine action.'),
    'prioritize_escalation_queue':('Gabriel','MIT','Prioritize supplied unresolved alerts by reported severity, age and unknown state; no suppression or automatic escalation.'),
    'review_incident_evidence_gaps':('Gabriel','MIT','Identify missing entity references and fact categories in case-bound supplied scope; never infer complete visibility.'),
    'correlate_system_events':('Gabriel','MIT','Review supplied same-entity cross-source event proximity; no causality or clock attestation.'),
    'map_asset_relationships':('Gabriel','MIT','Map reported entity links without asserting complete enterprise inventory.'),
    'review_process_parentage':('Gabriel','MIT','Review reported process parent links and conflicting parent assertions.'),
    'reconstruct_reported_remote_paths':('Gabriel','MIT','Enumerate bounded reported remote-session paths; movement remains unverified.'),
    'review_privileged_access_changes':('Gabriel','MIT','Review reported privilege grants and MFA changes with uncertain authorization; no account mutation.'),
    'analyze_response_dependencies':('Gabriel','MIT','Check reported target binding, dependencies and recovery before proposing action; execution remains denied.'),
    'review_incident_closure_evidence':('Gabriel','MIT','Review reported restore, service and control checks; never independently certify recovery or close incidents.'),
    'review_malware_memory_artifacts':('Gabriel','MIT','Summarize supplied malware and memory artifact metadata, integrity and custody assertions; never execute samples or inspect artifact bytes.'),
    'review_memory_dump_integrity':('Gabriel','MIT','Review integrity and custody assertions for supplied memory dump metadata only; never inspect artifact bytes.'),
    'review_malware_artifact_custody':('Gabriel','MIT','Review typed reported malware custody assertions and conflicts only; do not verify source custody or inspect artifact bytes.'),
    'review_memory_artifact_custody':('Gabriel','MIT','Review typed reported memory-dump custody assertions and conflicts only; do not verify source custody or inspect artifact bytes.'),
    'review_memory_artifact_scope':('Gabriel','MIT','Review reported memory artifact state and record counts only; process scope and coverage remain unverified.'),
    'review_exploit_authorization_context':('Gabriel','MIT','Review typed reported authorization assertions and conflicts only; do not treat them as permission or execute samples or exploits.'),
    'review_reported_malware_indicators':('Gabriel','MIT','Review case-bound reported malware indicator match and validity assertions without exposing indicator values, verifying reputation, or attributing activity.'),
    'review_binary_analysis_coverage':('Gabriel','MIT','Review typed assertions about binary analysis stages and limitations; do not inspect binary bytes or attest tool identity.'),
}


CATALOG.update({name:('Gabriel','MIT','Review supplied identity evidence for '+name.replace('_',' ')+'; no access changes.') for name in IDENTITY_SKILLS})
CATALOG.update({name:('Gabriel','MIT','Review supplied case-bound evidence for '+name.replace('_',' ')+'; no external action is authorized.') for name in HARDENING_SKILLS})
CATALOG.update({name:('Gabriel','MIT','Review supplied case-bound evidence for '+name.replace('_',' ')+'; no external action is authorized.') for name in TELEMETRY_TRIAGE_SKILLS})
CATALOG.update({name:('Gabriel','MIT','Review supplied case-bound evidence for '+name.replace('_',' ')+'; no external action is authorized.') for name in INTEL_HUNT_SKILLS})
CATALOG.update({name:('Gabriel','MIT','Review supplied case-bound evidence for '+name.replace('_',' ')+'; no external action is authorized.') for name in EXPOSURE_CLOUD_SKILLS})
CATALOG.update({name:('Gabriel','MIT','Review supplied case-bound evidence for '+name.replace('_',' ')+'; no external action is authorized.') for name in RESPONSE_RECOVERY_SKILLS})
CATALOG.update({name:('Gabriel','MIT','Review supplied case-bound evidence for '+name.replace('_',' ')+'; no external action is authorized.') for name in DFIR_ARTIFACT_SKILLS})
CATALOG.update({name:('Gabriel','MIT','Review supplied case-bound evidence for '+name.replace('_',' ')+'; no external action is authorized.') for name in SCOPE_EXTENDED_SKILLS})


IMPLEMENTATION_PATHS=(Path(__file__),Path(__file__).parents[1]/'toolbox'/'engine.py',Path(__file__).parents[1]/'toolbox'/'server.py',Path(__file__).with_name('reviewed_memory.py'),Path(__file__).with_name('memory.py'),Path(__file__).with_name('grounded_skills.py'),Path(__file__).with_name('catalog_skills.py'),
    Path(__file__).with_name('catalog_dfir.py'),Path(__file__).with_name('catalog_identity.py'),Path(__file__).with_name('catalog_identity_extended.py'),Path(__file__).with_name('catalog_detection.py'),
    Path(__file__).with_name('catalog_detection_sources.py'),Path(__file__).with_name('catalog_scope.py'),Path(__file__).with_name('catalog_hardening.py'),Path(__file__).with_name('catalog_telemetry_triage.py'),
    Path(__file__).with_name('catalog_telemetry.py'),Path(__file__).with_name('catalog_intelligence.py'),
    Path(__file__).with_name('catalog_exposure.py'),Path(__file__).with_name('catalog_cloud.py'),
    Path(__file__).with_name('catalog_timeline.py'),Path(__file__).with_name('catalog_hunting.py'),Path(__file__).with_name('catalog_recovery.py'),
    Path(__file__).with_name('catalog_intel_hunt.py'),Path(__file__).with_name('catalog_exposure_cloud_extended.py'),
    Path(__file__).with_name('catalog_response_recovery.py'),Path(__file__).with_name('catalog_dfir_artifacts.py'),
    Path(__file__).with_name('catalog_scope_extended.py'),Path(__file__).with_name('dfir_bounded_parsers.py'),
    Path(__file__).with_name('specialist_analysis.py'),Path(__file__).with_name('mcp_gateway.py'))


@lru_cache(maxsize=1)
def implementation_digest():
    return digest([sha256(path.read_bytes()).hexdigest() for path in IMPLEMENTATION_PATHS])


@lru_cache(maxsize=None)
def skill_digest(name):
    return sha256((SKILLS/name/'SKILL.md').read_bytes()).hexdigest()


def runtime_description(name):
    prefix='Use '+name+': '
    boundary=(' Fixed administrator-approved read-only input; no write or external action; analyst review required.'
        if name=='read_mcp_context' else ' Case-bound input; no external action; analyst review required.')
    budget=138-len(prefix)-len(boundary)
    purpose=CATALOG[name][2]
    if len(purpose)>budget:
        purpose=purpose[:budget].rsplit(' ',1)[0].rstrip('.,;:')+'.'
    return prefix+purpose+boundary


def manifest(role):
    role_name(role)
    return [dict(name=n,engine=CATALOG[n][0],license=CATALOG[n][1],selection=CATALOG[n][2],
        skill_sha256=skill_digest(n),
        input='job_bound_local_sources_no_model_arguments',version=VERSION,
        purpose=CATALOG[n][2],when_to_use=CATALOG[n][2],args_format='requested_actions=[tool_name]; runtime supplies job-bound evidence; no arbitrary arguments',
        description=(CATALOG_RUNTIME_GUIDANCE if n in CATALOG_SKILLS else runtime_description(n)),
        implementation_sha256=implementation_digest()) for n in TOOLS[role]]


def instructions(role):
    # Compact purpose lines preserve the admitted contract without exceeding the fixed model-request ceiling.
    names=tuple(n for n in TOOLS[role] if n not in CATALOG_SKILLS)
    value='\n'.join(runtime_description(n) for n in names)
    return value+('\n'+CATALOG_RUNTIME_GUIDANCE if any(n in CATALOG_SKILLS for n in TOOLS[role]) else '')


def remote(name,data=None):
    client=None
    try:
        context=ssl.create_default_context(cafile=os.environ['GABRIEL_TOOLBUS_CA_FILE'])
        client=http.client.HTTPSConnection('investigation-tools',8450,context=context,timeout=7)
        headers={'Authorization':'Bearer '+Path(os.environ['GABRIEL_TOOLBUS_TOOLS_TOKEN_FILE']).read_text().strip()}
        if name=='inspect_toolkit':client.request('GET','/health',headers=headers)
        else:client.request('POST','/analyze',body=canonical(dict(tool=name,data=base64.b64encode(data).decode())),headers=dict(headers,**{'Content-Type':'application/json'}))
        response=client.getresponse();raw=response.read(8193)
        if response.status!=200 or len(raw)>8192:raise ValueError
        result=json.loads(raw)
        if type(result) is not dict:raise ValueError
        if name=='inspect_toolkit':
            available=result.get('status')=='ready' and result.get('packages')=={'yara-python':'4.5.4','dpkt':'1.9.8'} and set(result.get('tools',[]))==REMOTE and result.get('engine_sha256')==sha256((Path(__file__).parents[1]/'toolbox'/'engine.py').read_bytes()).hexdigest()
            return dict(status='ready' if available else 'version_mismatch',packaged_tools_ready=available,
                expected_packages={'yara-python':'4.5.4','dpkt':'1.9.8'},automatic_installation=False)
        return minimized(name,result)
    except (OSError,http.client.HTTPException,ValueError,TypeError,KeyError):
        return dict(status='tool_unavailable',required_action='check_private_toolbox_service',automatic_installation=False)
    finally:
        if client is not None:client.close()


def minimized(name,row):
    """Accept only closed identifiers/counts across the parser boundary."""
    if row.get('status')!='analyzed':
        status=row.get('status')
        return dict(status=status if status in {'unsupported_format','unsupported_link_type','analysis_failed'} else 'analysis_failed')
    out=dict(status='analyzed',source_authenticity='unverified',attack_status='unknown')
    if name=='scan_artifacts':
        names=row['matched_rule_ids']
        allowed={'powershell_encoded_command','windows_shadow_copy_deletion','credential_dump_reference','certutil_download_reference','bitsadmin_transfer_reference','scheduled_task_create_reference','rundll32_script_reference','wmic_process_create_reference'}
        if type(names) is not list or len(names)>8 or any(n not in allowed for n in names):raise ValueError
        out.update(matched_rule_ids=names,rules_evaluated=8,coverage='reviewed_text_patterns_only',maliciousness='unqualified')
    else:
        keys=('packet_count','unique_endpoints','directed_flow_count','malformed_packets') if name=='inspect_packets' else ('record_count','unique_entities','five_failures_in_300s_groups','failure_burst_then_success_groups')
        for key in keys:
            if type(row[key]) is not int or not 0<=row[key]<=20000:raise ValueError
            out[key]=row[key]
        field='protocol_counts' if name=='inspect_packets' else 'outcome_counts'
        allowed={'tcp','udp','other_ip','non_ip','tcp_syn_without_ack','tcp_reset'} if name=='inspect_packets' else {'failure','success','blocked','observed'}
        counts=row[field]
        if type(counts) is not dict or not set(counts)<=allowed or any(type(n) is not int or not 0<=n<=10000 for n in counts.values()):raise ValueError
        out[field]=counts
        if name=='inspect_packets':
            duration=row['supplied_duration_seconds']
            if type(duration) not in {int,float} or not math.isfinite(duration) or not 0<=duration<=1e12:raise ValueError
            out['supplied_duration_seconds']=duration
        else:out['duplicates_deduplicated']=False
    return out


def facts_for(document,role):
    return dict(document,facts=[f for f in document['facts'] if f['type'] in ROLE_TYPES[role] or f['type']=='coverage'])


def native(name,document,role,ref_count,*,verified_refs=None):
    facts=document['facts']
    if name in GROUNDED_SKILLS:return grounded_evaluate(name,document,verified_refs=verified_refs)
    if name in CATALOG_SKILLS:
        from gabriel.identity.catalog_skills import evaluate as catalog_evaluate
        return catalog_evaluate(name,document,verified_refs=verified_refs)
    if name=='verify_sources':return dict(verified_artifact_count=ref_count-1,source_authenticity='unverified')
    if name=='inspect_timeline':
        times=sorted((f['event_time'] for f in facts),key=lambda t:datetime.fromisoformat(t.replace('Z','+00:00')))
        return dict(earliest=times[0],latest=times[-1],reported_as_of=document['as_of'],source_clock_verified=False)
    if name=='review_rules':
        result=analyze(role,document,'local-input')
        return dict(urgency=result['urgency'],observations=[r['statement'] for r in result['observations']],hypotheses=[r['statement'] for r in result['hypotheses']],qualified=False)
    if name=='assess_exposure':
        exposures=[f['data'] for f in facts if f['type']=='exposure']
        urgent=sum(d['severity'] in {'critical','high'} and d['reachable']=='yes' and d['mitigated']=='no' for d in exposures)
        return dict(urgent_exposure_count=urgent,exposure_count=len(exposures),
            urgency='urgent_review' if urgent else 'review',exploitation='not_established',coverage='supplied_facts_only')
    if name=='correlate_events':
        entities={f['entity_id'] for f in facts if f['entity_id']}
        activities=[f['data'] for f in facts if f['type']=='activity']
        return dict(fact_count=len(facts),unique_entities=len(entities),
            failure_fact_count=sum(a['outcome']=='failure' for a in activities),
            success_fact_count=sum(a['outcome']=='success' for a in activities),
            counts_may_overlap=True,attack_status='unknown')
    raise AccessDenied('specialist_tool_not_admitted')


def _compact_mcp_value(value, depth=0, key=''):
    from gabriel.identity.mcp_gateway import SENSITIVE_KEY
    if SENSITIVE_KEY.search(key):
        return '[hidden]'
    if depth > 5:
        return '[truncated]'
    if isinstance(value, dict):
        return {str(child_key)[:48]: _compact_mcp_value(child, depth + 1, str(child_key)) for child_key, child in list(value.items())[:16]}
    if isinstance(value, list):
        return [_compact_mcp_value(child, depth + 1, key) for child in value[:8]]
    if isinstance(value, str):
        return value[:160]
    return value


def _compact_mcp_result(result):
    entry=dict(status=result['status'],source_result_digest=result['result_digest'],raw_result_exported=False,
        output_schema_validated=result.get('output_schema_validated') is True)
    if result['status']!='read_only_result':
        return entry
    compacted=_compact_mcp_value(result.get('result'))
    encoded=canonical(compacted)
    if len(encoded)>MAX_MCP_RESULT_BYTES:
        entry.update(status='result_summary_too_large',result_summary_exported=False)
        return entry
    entry.update(result=compacted,exported_result_digest=sha256(encoded).hexdigest(),result_summary_exported=True)
    return entry


def _mcp_context(service,token,role,vault=None,unchanged=None):
    try:
        if vault is None:
            from gabriel.identity.vault import ProviderKeyRing,ProviderVault
            vault=ProviderVault(service._dsn,ProviderKeyRing.from_file(os.environ.get('GABRIEL_PROVIDER_KEYRING_FILE')))
        from gabriel.identity.mcp_gateway import McpGateway
        gateway=McpGateway(vault)
    except IdentityError as exc:
        return dict(status='mcp_gateway_unavailable',error=str(exc)[:96],reads=[],omitted_template_count=0,
            read_limit=MAX_MCP_READS,external_context='unavailable',raw_result_exported=False)
    from gabriel.identity.model_protocol import ProbeError
    from gabriel.identity.vault import SecretUnavailable
    rows=gateway.templates_for_role(token,role,limit=MAX_MCP_READS)
    selected=rows[:MAX_MCP_READS]
    reads=[]
    for row in selected:
        base=dict(template=row['name'],connection=row['connection_name'],tool=row['tool'],argument_digest=row['argument_digest'],
            source_authenticity='unverified',freshness='current_unverified',external_actions_authorized=False)
        if unchanged is not None:unchanged()
        try:
            result=gateway.read_template(token,row['id'],role)
            reads.append(dict(base,**_compact_mcp_result(result)))
        except (ProbeError,SecretUnavailable) as exc:
            reads.append(dict(base,status='read_failed',error=str(exc)[:96],result_summary_exported=False))
        except AccessDenied as exc:
            if str(exc) not in {'mcp_connection_scope_denied','mcp_tool_not_admitted','mcp_template_arguments_not_admitted'}:
                raise
            reads.append(dict(base,status='read_no_longer_admitted',error=str(exc),result_summary_exported=False))
    omitted=(int(rows[0]['total_count'])-len(selected)) if rows else 0
    successes=sum(row['status']=='read_only_result' for row in reads)
    if not rows:
        status='no_admitted_templates'
    elif successes==len(selected) and successes:
        status='completed'
    elif successes:
        status='partially_available'
    else:
        status='reads_unavailable'
    return dict(status=status,
        reads=reads,omitted_template_count=omitted,read_limit=MAX_MCP_READS,
        external_context='unverified',raw_result_exported=False)


def execute(service,token,case_id,input_evidence_id,role,name,*,job_id=None,vault=None):
    role_name(role)
    if name not in TOOLS[role]:raise AccessDenied('specialist_tool_not_admitted')
    def scope(conn):
        p=service._human(conn,token,write=True,content=True)
        case=service._case(conn,p,case_id,open_only=True)
        if job_id is not None:
            from gabriel.identity.specialist_agents import job
            current=job(service,conn,p,job_id)
            if current['case_id']!=case['id'] or current['input_evidence_id']!=identifier(input_evidence_id) or current['role']!=role:
                raise AccessDenied('specialist_tool_job_mismatch')
        from gabriel.identity.specialist_analysis_runs import verified_input
        original,document,refs=verified_input(service,conn,p,case,identifier(input_evidence_id))
        return p,original,facts_for(document,role),refs
    with connection(service._dsn) as conn:
        p,original,document,refs=scope(conn)
        if not document['facts']:raise AccessDenied('specialist_tool_requires_role_evidence')
        binding=digest(document)
        sources=[]
        if name in REMOTE:
            eids=sorted({f['evidence_id'] for f in document['facts']})
            if len(eids)>8:raise AccessDenied('tool_requires_narrower_source_scope')
            total=0
            for eid in eids:
                row=service._evidence(conn,p,identifier(eid));body=service._verify(conn,row)
                total+=len(body)
                if len(body)>1048576 or total>4194304:raise AccessDenied('tool_source_byte_limit')
                sources.append((body,['o'+str(i) for i,f in enumerate(document['facts'],1) if f['evidence_id']==eid]))
        _audit(conn,'specialist_tool.started',p,original['id'])
    if name=='inspect_toolkit':result=remote(name)
    elif name in REMOTE:
        readiness=remote('inspect_toolkit')
        if readiness.get('packaged_tools_ready'):
            outputs=[]
            for data,references in sources:
                with connection(service._dsn) as conn:
                    _,_,current,_=scope(conn)
                    if digest(current)!=binding:raise AccessDenied('tool_source_changed')
                outputs.append(dict(remote(name,data),references=references))
            result=dict(artifacts=outputs,coverage='selected_sources_only')
        else:result=readiness
    elif name=='read_mcp_context':
        def unchanged():
            with connection(service._dsn) as conn:
                _,_,current,_=scope(conn)
                if digest(current)!=binding:raise AccessDenied('tool_source_changed')
        result=_mcp_context(service,token,role,vault=vault,unchanged=unchanged)
    elif name=='review_memory':
        from gabriel.identity.reviewed_memory import build
        with connection(service._dsn) as conn:
            p,_,current,_=scope(conn)
            memory_context=build(service,conn,p,service._case(conn,p,case_id),current,role)
        result=memory_context['result']
    else:result=native(name,document,role,len(refs),verified_refs=refs)
    with connection(service._dsn) as conn:
        p,original,current,_=scope(conn)
        if digest(current)!=binding:raise AccessDenied('tool_source_changed')
        if name=='review_memory':
            from gabriel.identity.reviewed_memory import verify
            verify(service,conn,p,service._case(conn,p,case_id),current,role,
                dict(result=result,_reviewed_memory=dict(records=memory_context['records'],lineage=memory_context['lineage'])))
        _audit(conn,'specialist_tool.completed',p,original['id'])
    value=dict(tool=name,result=result)
    if name=='review_memory':value['_reviewed_memory']=dict(records=memory_context['records'],lineage=memory_context['lineage'])
    return value


def inspect(service,token,case_id,input_evidence_id,role,name,request_id,*,vault=None):
    result=execute(service,token,case_id,input_evidence_id,role,name,vault=vault)
    artifact=service.acquire(token,case_id,request_id,canonical(dict(version=VERSION,role=role,
        input_evidence_id=str(input_evidence_id),tool_result=result,requires_review=True)).decode(),
        'Local investigation tool report',approved=True,parent_id=input_evidence_id)
    return dict(state='local_tool_report_ready_requires_review',report_evidence_id=artifact['id'],model_used=False,result=result)
