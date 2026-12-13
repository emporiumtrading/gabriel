"""Bounded case environment views over reviewed, untrusted typed evidence."""
from gabriel.identity.attack_pattern_runs import GAPS,public
from gabriel.identity.attack_patterns import normalized
import json
import re
from gabriel.identity.evidence_store import canonical
from gabriel.identity.model_protocol import decode
from gabriel.identity.service import AccessDenied,InvalidIdentityInput,_audit,connection,identifier
from gabriel.identity.specialist_analysis import at,require
from gabriel.identity.specialist_contracts import digest

VERSION='case-environment-view-v1'


def assess_source(service,token,case_id,evidence_id,*,owner,coverage,authority,freshness,effectiveness,discrepancy_review,recovery_dependencies,correction_reason=None):
    values=dict(owner=owner,discrepancy_review=discrepancy_review,recovery_dependencies=recovery_dependencies)
    for name,value in values.items():
        if type(value) is not str or not 1<=len(value.strip())<=500 or any(ord(ch)<32 and ch not in '\n\t' for ch in value):
            raise AccessDenied('invalid_environment_assessment')
        values[name]=value.strip()
    if len(values['owner'])>200:raise AccessDenied('invalid_environment_assessment')
    if correction_reason is not None and (type(correction_reason) is not str or not 1<=len(correction_reason.strip())<=500
            or any(ord(ch)<32 and ch not in '\n\t' for ch in correction_reason)):
        raise AccessDenied('invalid_environment_assessment')
    if coverage not in {'complete','partial','unknown'}:raise AccessDenied('invalid_environment_assessment')
    if authority not in {'confirmed','limited','unverified'}:raise AccessDenied('invalid_environment_assessment')
    if freshness not in {'current','stale','unknown'}:raise AccessDenied('invalid_environment_assessment')
    if effectiveness not in {'effective','partial','ineffective','not_assessed'}:raise AccessDenied('invalid_environment_assessment')
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True,content=True)
        if p.role not in {'owner','admin'}:raise AccessDenied('environment_assessment_owner_required')
        case=service._case(conn,p,case_id)
        evidence_id=identifier(evidence_id)
        row=service._evidence(conn,p,evidence_id)
        if row['case_id']!=case['id']:raise AccessDenied('environment_source_binding_mismatch')
        if row['source_kind']=='model_generated_text' or conn.execute('''SELECT 1 FROM gabriel_identity.model_answer_intents
            WHERE organization_id=%s AND ingestion_id=%s''',(p.organization_id,row['ingestion_id'])).fetchone():
            raise AccessDenied('model_answer_is_not_environment_source')
        service._verify(conn,row)
        service._custody(conn,p,row,'accessed')
        previous=conn.execute('''SELECT revision FROM gabriel_identity.environment_source_assessments
            WHERE organization_id=%s AND case_id=%s AND evidence_id=%s FOR UPDATE''',
            (p.organization_id,case['id'],evidence_id)).fetchone()
        if previous and correction_reason is None:
            raise AccessDenied('environment_correction_reason_required')
        reason=(correction_reason.strip() if correction_reason else
            'Initial source assessment' if not previous else 'Owner/admin reassessment; reason not supplied')
        saved=conn.execute('''INSERT INTO gabriel_identity.environment_source_assessments
            (organization_id,case_id,evidence_id,reported_owner,coverage,authority,freshness,effectiveness,
                discrepancy_review,recovery_dependencies,assessed_by)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (organization_id,case_id,evidence_id) DO UPDATE SET
                reported_owner=EXCLUDED.reported_owner,coverage=EXCLUDED.coverage,authority=EXCLUDED.authority,
                freshness=EXCLUDED.freshness,effectiveness=EXCLUDED.effectiveness,
                discrepancy_review=EXCLUDED.discrepancy_review,recovery_dependencies=EXCLUDED.recovery_dependencies,
                assessed_by=EXCLUDED.assessed_by,revision=gabriel_identity.environment_source_assessments.revision+1,
                updated_at=clock_timestamp()
            RETURNING revision''',(p.organization_id,case['id'],evidence_id,values['owner'],coverage,authority,freshness,
                effectiveness,values['discrepancy_review'],values['recovery_dependencies'],p.user_id)).fetchone()
        snapshot=dict(owner=values['owner'],coverage=coverage,authority=authority,freshness=freshness,
            effectiveness=effectiveness,discrepancy_review=values['discrepancy_review'],
            recovery_dependencies=values['recovery_dependencies'],assessment_state='owner_reported_unverified')
        conn.execute('''INSERT INTO gabriel_identity.environment_assessment_history
            (organization_id,case_id,evidence_id,assessment_kind,revision,change_reason,snapshot,assessed_by)
            VALUES (%s,%s,%s,'source',%s,%s,%s::jsonb,%s)''',
            (p.organization_id,case['id'],evidence_id,saved['revision'],reason,json.dumps(snapshot),p.user_id))
        _audit(conn,'environment.source_assessment_recorded',p,evidence_id)
        return dict(case_id=str(case['id']),evidence_id=str(evidence_id),revision=saved['revision'],
            assessment_state='owner_reported_unverified')


def assess_control(service,token,case_id,evidence_id,*,control_key,control_name,configuration,effectiveness,correction_reason=None):
    text_values=(control_name,configuration)
    if (type(control_key) is not str or not re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}',control_key)
            or any(type(value) is not str or not value.strip() or any(ord(ch)<32 or ord(ch)==127 for ch in value)
                for value in text_values)
            or len(control_name.strip())>120 or len(configuration.strip())>1000
            or correction_reason is not None and (type(correction_reason) is not str or not 1<=len(correction_reason.strip())<=500
                or any(ord(ch)<32 and ch not in '\n\t' for ch in correction_reason))
            or effectiveness not in {'effective','partial','ineffective','not_assessed'}):
        raise AccessDenied('invalid_environment_control')
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True,content=True)
        if p.role not in {'owner','admin'}:raise AccessDenied('environment_control_owner_required')
        case=service._case(conn,p,case_id)
        evidence_id=identifier(evidence_id)
        row=service._evidence(conn,p,evidence_id)
        if row['case_id']!=case['id']:raise AccessDenied('environment_source_binding_mismatch')
        if row['source_kind']=='model_generated_text' or conn.execute('''SELECT 1 FROM gabriel_identity.model_answer_intents
            WHERE organization_id=%s AND ingestion_id=%s''',(p.organization_id,row['ingestion_id'])).fetchone():
            raise AccessDenied('model_answer_is_not_environment_source')
        source=conn.execute('''SELECT 1 FROM gabriel_identity.environment_source_assessments
            WHERE organization_id=%s AND case_id=%s AND evidence_id=%s''',
            (p.organization_id,case['id'],evidence_id)).fetchone()
        if not source:raise AccessDenied('environment_source_assessment_required')
        service._verify(conn,row)
        service._custody(conn,p,row,'accessed')
        previous=conn.execute('''SELECT revision FROM gabriel_identity.environment_control_assessments
            WHERE organization_id=%s AND case_id=%s AND evidence_id=%s AND control_key=%s FOR UPDATE''',
            (p.organization_id,case['id'],evidence_id,control_key)).fetchone()
        if previous and correction_reason is None:
            raise AccessDenied('environment_correction_reason_required')
        reason=(correction_reason.strip() if correction_reason else
            'Initial control assessment' if not previous else 'Owner/admin control reassessment; reason not supplied')
        saved=conn.execute('''INSERT INTO gabriel_identity.environment_control_assessments
            (organization_id,case_id,evidence_id,control_key,control_name,reported_configuration,
                reported_effectiveness,assessed_by)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (organization_id,case_id,evidence_id,control_key) DO UPDATE SET
                control_name=EXCLUDED.control_name,reported_configuration=EXCLUDED.reported_configuration,
                reported_effectiveness=EXCLUDED.reported_effectiveness,assessed_by=EXCLUDED.assessed_by,
                revision=gabriel_identity.environment_control_assessments.revision+1,updated_at=clock_timestamp()
            RETURNING revision''',(p.organization_id,case['id'],evidence_id,control_key,control_name.strip(),
                configuration.strip(),effectiveness,p.user_id)).fetchone()
        snapshot=dict(control_key=control_key,control_name=control_name.strip(),
            reported_configuration=configuration.strip(),reported_effectiveness=effectiveness,
            assessment_state='owner_reported_unverified',source_verified=False)
        conn.execute('''INSERT INTO gabriel_identity.environment_assessment_history
            (organization_id,case_id,evidence_id,assessment_kind,control_key,revision,change_reason,snapshot,assessed_by)
            VALUES (%s,%s,%s,'control',%s,%s,%s,%s::jsonb,%s)''',
            (p.organization_id,case['id'],evidence_id,control_key,saved['revision'],reason,json.dumps(snapshot),p.user_id))
        _audit(conn,'environment.control_assessment_recorded',p,evidence_id)
        return dict(case_id=str(case['id']),evidence_id=str(evidence_id),control_key=control_key,
            revision=saved['revision'],assessment_state='owner_reported_unverified')


def organization_view(service,token):
    with connection(service._dsn) as conn:
        p=service._human(conn,token)
        if p.role not in {'owner','admin'}:raise AccessDenied('environment_owner_required')
        cases=conn.execute('''SELECT count(*) AS total,
            count(*) FILTER (WHERE state='open') AS open,
            count(*) FILTER (WHERE state='closed') AS closed
            FROM gabriel_identity.cases WHERE organization_id=%s''',(p.organization_id,)).fetchone()
        snapshots=conn.execute('''SELECT count(DISTINCT case_id) AS cases
            FROM gabriel_identity.attack_pattern_runs WHERE organization_id=%s''',(p.organization_id,)).fetchone()
        sources=conn.execute('''SELECT count(*) AS reported_sources,
            count(*) FILTER (WHERE coverage='complete') AS coverage_complete,
            count(*) FILTER (WHERE coverage='partial') AS coverage_partial,
            count(*) FILTER (WHERE coverage='unknown') AS coverage_unknown,
            count(*) FILTER (WHERE freshness='current') AS freshness_current,
            count(*) FILTER (WHERE freshness='stale') AS freshness_stale,
            count(*) FILTER (WHERE freshness='unknown') AS freshness_unknown,
            count(*) FILTER (WHERE authority='confirmed') AS authority_reported_confirmed,
            count(*) FILTER (WHERE authority='limited') AS authority_limited,
            count(*) FILTER (WHERE authority='unverified') AS authority_unverified,
            count(*) FILTER (WHERE effectiveness='effective') AS effectiveness_reported_effective,
            count(*) FILTER (WHERE effectiveness='partial') AS effectiveness_partial,
            count(*) FILTER (WHERE effectiveness='ineffective') AS effectiveness_reported_ineffective,
            count(*) FILTER (WHERE effectiveness='not_assessed') AS effectiveness_not_assessed
            FROM gabriel_identity.environment_source_assessments WHERE organization_id=%s''',(p.organization_id,)).fetchone()
        controls=conn.execute('''SELECT count(*) AS reported_controls,
            count(*) FILTER (WHERE reported_effectiveness='effective') AS effectiveness_reported_effective,
            count(*) FILTER (WHERE reported_effectiveness='partial') AS effectiveness_partial,
            count(*) FILTER (WHERE reported_effectiveness='ineffective') AS effectiveness_reported_ineffective,
            count(*) FILTER (WHERE reported_effectiveness='not_assessed') AS effectiveness_not_assessed
            FROM gabriel_identity.environment_control_assessments WHERE organization_id=%s''',(p.organization_id,)).fetchone()
        inventory=conn.execute('''SELECT s.case_id,c.title AS case_title,c.state AS case_state,s.evidence_id,
            s.reported_owner,s.coverage,s.authority,s.freshness,s.effectiveness,s.discrepancy_review,
            s.recovery_dependencies,s.revision,s.updated_at,
            coalesce(json_agg(jsonb_build_object('control_key',x.control_key,'control_name',x.control_name,
                'reported_effectiveness',x.reported_effectiveness,'revision',x.revision)
                ORDER BY x.control_key) FILTER (WHERE x.control_key IS NOT NULL),'[]'::json) AS controls
            FROM gabriel_identity.environment_source_assessments s
            JOIN gabriel_identity.cases c ON (c.organization_id,c.id)=(s.organization_id,s.case_id)
            LEFT JOIN gabriel_identity.environment_control_assessments x
                ON (x.organization_id,x.case_id,x.evidence_id)=(s.organization_id,s.case_id,s.evidence_id)
            WHERE s.organization_id=%s
            GROUP BY s.case_id,c.title,c.state,s.evidence_id,s.reported_owner,s.coverage,s.authority,
                s.freshness,s.effectiveness,s.discrepancy_review,s.recovery_dependencies,s.revision,s.updated_at
            ORDER BY s.updated_at DESC,s.case_id,s.evidence_id LIMIT 201''',(p.organization_id,)).fetchall()
        snapshot_rows=conn.execute('''SELECT * FROM (
                SELECT r.*,c.title AS case_title,c.state AS case_state,
                    row_number() OVER (PARTITION BY r.case_id ORDER BY r.created_at DESC,r.id DESC) AS snapshot_rank
                FROM gabriel_identity.attack_pattern_runs r
                JOIN gabriel_identity.cases c ON (c.organization_id,c.id)=(r.organization_id,r.case_id)
                WHERE r.organization_id=%s
            ) recent WHERE snapshot_rank<=5 ORDER BY created_at DESC,id DESC LIMIT 201''',(p.organization_id,)).fetchall()
        source_inventory=[dict(case_id=str(row['case_id']),case_title=row['case_title'],case_state=row['case_state'],
            evidence_id=str(row['evidence_id']),owner=row['reported_owner'],coverage=row['coverage'],
            authority=row['authority'],freshness=row['freshness'],effectiveness=row['effectiveness'],
            discrepancy_review=row['discrepancy_review'],recovery_dependencies=row['recovery_dependencies'],
            revision=row['revision'],updated_at=row['updated_at'].isoformat(),controls=row['controls'],
            assessment_state='owner_reported_unverified',latest_snapshot_id=None,last_seen_snapshot_at=None) for row in inventory]
        source_by_key={(item['case_id'],item['evidence_id']):item for item in source_inventory}
        assessed=set(source_by_key)
        reviewed_snapshots=[]
        snapshot_history_unavailable=0
        for snapshot_row in snapshot_rows[:200]:
            try:
                review=public(snapshot_row)
            except (AccessDenied,InvalidIdentityInput,ValueError,TypeError,KeyError):
                snapshot_history_unavailable+=1
                continue
            snapshot_id=str(snapshot_row['id'])
            snapshot_time=review['created_at']
            references=review['packet']['references']
            reviewed_snapshots.append(dict(snapshot_id=snapshot_id,case_id=str(snapshot_row['case_id']),
                case_title=snapshot_row['case_title'],case_state=snapshot_row['case_state'],
                observed_at=snapshot_time,position='latest' if snapshot_row['snapshot_rank']==1 else 'prior',
                source_reference_count=len(references)))
            for ref in references:
                evidence_id=str(identifier(ref['record_id']))
                key=(str(snapshot_row['case_id']),evidence_id)
                if key in assessed:
                    item=source_by_key[key]
                    if item['latest_snapshot_id'] is None:
                        item['latest_snapshot_id']=snapshot_id
                        item['last_seen_snapshot_at']=snapshot_time
                    continue
                item=dict(case_id=key[0],case_title=snapshot_row['case_title'],
                    case_state=snapshot_row['case_state'],evidence_id=evidence_id,owner='unknown',
                    coverage='not_assessed',authority='unverified',freshness='not_assessed',
                    effectiveness='not_assessed',discrepancy_review='not_assessed',
                    recovery_dependencies='unknown',revision=0,updated_at=None,controls=[],
                    assessment_state='not_assessed',latest_snapshot_id=snapshot_id,
                    last_seen_snapshot_at=snapshot_time)
                source_inventory.append(item)
                source_by_key[key]=item
                assessed.add(key)
        _audit(conn,'environment.organization_summary_read',p,p.organization_id)
        profile=dict(version='organization-environment-summary-v1',organization_id=str(p.organization_id),
            cases=dict(cases),cases_with_reviewed_snapshots=snapshots['cases'],
            source_assessments=dict(sources),control_assessments=dict(controls),
            source_inventory=source_inventory[:200],
            source_inventory_truncated=len(inventory)>200 or len(snapshot_rows)>200 or len(source_inventory)>200,
            reviewed_snapshots=reviewed_snapshots,reviewed_snapshots_truncated=len(snapshot_rows)>200,
            reviewed_snapshots_unavailable=snapshot_history_unavailable,
            current_environment_verified=False,live_coverage_verified=False,
            security_effectiveness_validated=False,compliance_assessed=False,
            assessment_state='owner_reported_aggregate_unverified')
        return dict(profile=profile,digest=digest(profile))


def view(service,token,case_id,*,include_identifiers=False):
    if type(include_identifiers) is not bool: raise AccessDenied('explicit_environment_content_scope_required')
    with connection(service._dsn) as conn:
        p=service._human(conn,token,content=include_identifiers)
        case=service._case(conn,p,case_id)
        rows=conn.execute('''SELECT * FROM gabriel_identity.attack_pattern_runs WHERE organization_id=%s AND case_id=%s
            ORDER BY created_at DESC,id DESC LIMIT 21''',(p.organization_id,case['id'])).fetchall()
        result=dict(version=VERSION,case_id=str(case['id']),coverage='partial',source_authenticity='unverified',
            current_environment_verified=False,live_coverage_verified=False,security_effectiveness_validated=False,
            compliance_assessed=False,control_evidence_state='unknown_stale',ownership_state='unknown',
            recovery_dependencies_state='unknown',source_bytes_checked=False,identifiers_included=False,
            source_clock_ahead=None,snapshot_age_seconds=None,freshness_assessment='not_assessed',
            window='latest_reviewed_snapshot',older_snapshots_omitted=len(rows)>1,
            snapshot_history=[],snapshot_history_truncated=len(rows)>20,snapshot_history_unavailable=0,
            latest_snapshot_unavailable=False,
            assessment_history=[],assessment_history_truncated=False,controls=[],assets=[],identities=[],relationships=[],source_assessments=[],
            unassessed_dimensions=['source_ownership','source_coverage','source_authority','source_freshness','control_effectiveness','discrepancy_review','recovery_dependencies'])
        for history_row in rows[:20]:
            try:
                history=public(history_row)
            except (AccessDenied,InvalidIdentityInput,ValueError,TypeError,KeyError):
                result['snapshot_history_unavailable']+=1
                continue
            history_packet=history['packet']
            history_playbook=history_packet.get('hunt_playbook') or {}
            result['snapshot_history'].append(dict(review_id=history['id'],review_created_at=history['created_at'],
                supplied_as_of=history_packet['as_of'],playbook_id=history_playbook.get('id','unknown'),
                event_count=history['result']['unique_event_count'],
                forwarded_duplicate_count=history['result']['forwarded_duplicate_count'],
                source_reference_count=len(history_packet['references']),
                declared_missing_sources=history['result']['missing_sources']))
        if not rows:
            result.update(status='no_supported_snapshot',snapshot=None,missing_sources=sorted(GAPS))
        else:
            try:
                review=public(rows[0])
            except (AccessDenied,InvalidIdentityInput,ValueError,TypeError,KeyError):
                if include_identifiers:
                    raise AccessDenied('latest_environment_snapshot_unavailable') from None
                result.update(status='latest_snapshot_unavailable',snapshot=None,missing_sources=sorted(GAPS),
                    latest_snapshot_unavailable=True)
            else:
                packet=review['packet']
                result.update(status='metadata_only',snapshot=dict(review_id=review['id'],review_created_at=review['created_at'],
                    supplied_as_of=packet['as_of'],input_evidence_id=packet['input_evidence_id'],input_digest=packet['input_digest'],
                    unique_event_count=review['result']['unique_event_count'],forwarded_duplicate_count=review['result']['forwarded_duplicate_count']),
                    missing_sources=review['result']['missing_sources'])
                server_time=conn.execute('SELECT clock_timestamp() AS t').fetchone()['t']
                supplied_time=at(packet['as_of'])
                result['source_clock_ahead']=supplied_time>server_time
                result['snapshot_age_seconds']=max(0,int((server_time-supplied_time).total_seconds()))
                if include_identifiers:
                    sources={}
                    for ref in packet['references']:
                        eid=identifier(ref['record_id']);row=service._evidence(conn,p,eid)
                        if row['case_id']!=case['id'] or row['digest']!=ref['digest']:
                            raise AccessDenied('environment_source_binding_mismatch')
                        if row['source_kind']=='model_generated_text' or conn.execute('''SELECT 1 FROM gabriel_identity.model_answer_intents
                                WHERE organization_id=%s AND ingestion_id=%s''',(p.organization_id,row['ingestion_id'])).fetchone():
                            raise AccessDenied('model_answer_is_not_environment_source')
                        body=service._verify(conn,row);service._custody(conn,p,row,'accessed')
                        sources[str(eid)]=(row,body)
                    result['source_assessments']=[dict(evidence_id=eid,source_kind=row['source_kind'],
                        content_integrity='verified_at_review',source_verified=False,owner='unknown',coverage='not_assessed',
                        authority='unverified',freshness='not_assessed',effectiveness='not_assessed',
                        discrepancy_review='not_assessed',recovery_dependencies='unknown',
                        assessment_state='not_assessed',revision=0,assessed_by=None,updated_at=None)
                        for eid,(row,_) in sorted(sources.items())]
                    assessment_rows=conn.execute('''SELECT evidence_id,reported_owner,coverage,authority,freshness,effectiveness,
                        discrepancy_review,recovery_dependencies,revision,assessed_by,updated_at
                        FROM gabriel_identity.environment_source_assessments
                        WHERE organization_id=%s AND case_id=%s AND evidence_id=ANY(%s)''',
                        (p.organization_id,case['id'],[identifier(eid) for eid in sources])).fetchall()
                    assessments={str(row['evidence_id']):row for row in assessment_rows}
                    for item in result['source_assessments']:
                        assessment=assessments.get(item['evidence_id'])
                        if assessment:
                            item.update(owner=assessment['reported_owner'],coverage=assessment['coverage'],authority=assessment['authority'],
                                freshness=assessment['freshness'],effectiveness=assessment['effectiveness'],
                                discrepancy_review=assessment['discrepancy_review'],recovery_dependencies=assessment['recovery_dependencies'],
                                revision=assessment['revision'],assessed_by=str(assessment['assessed_by']),
                                updated_at=assessment['updated_at'].isoformat(),assessment_state='owner_reported_unverified')
                    control_rows=conn.execute('''SELECT evidence_id,control_key,control_name,reported_configuration,
                        reported_effectiveness,revision,assessed_by,updated_at
                        FROM gabriel_identity.environment_control_assessments
                        WHERE organization_id=%s AND case_id=%s AND evidence_id=ANY(%s)
                        ORDER BY evidence_id,control_key''',(p.organization_id,case['id'],[identifier(eid) for eid in sources])).fetchall()
                    result['controls']=[dict(evidence_id=str(row['evidence_id']),control_key=row['control_key'],
                        control_name=row['control_name'],reported_configuration=row['reported_configuration'],
                        reported_effectiveness=row['reported_effectiveness'],revision=row['revision'],
                        assessed_by=str(row['assessed_by']),updated_at=row['updated_at'].isoformat(),
                        assessment_state='owner_reported_unverified',source_verified=False) for row in control_rows]
                    history_rows=conn.execute('''SELECT evidence_id,assessment_kind,control_key,revision,change_reason,snapshot,assessed_by,created_at
                        FROM gabriel_identity.environment_assessment_history
                        WHERE organization_id=%s AND case_id=%s AND evidence_id=ANY(%s)
                        ORDER BY created_at DESC,id DESC LIMIT 21''',
                        (p.organization_id,case['id'],[identifier(eid) for eid in sources])).fetchall()
                    result['assessment_history_truncated']=len(history_rows)>20
                    result['assessment_history']=[dict(evidence_id=str(row['evidence_id']),assessment_kind=row['assessment_kind'],
                        control_key=row['control_key'],revision=row['revision'],change_reason=row['change_reason'],
                        snapshot=row['snapshot'],assessed_by=str(row['assessed_by']),created_at=row['created_at'].isoformat())
                        for row in history_rows[:20]]
                    document=decode(sources[packet['input_evidence_id']][1].decode('utf-8'))
                    events=normalized(document,case['id'])
                    expected={event['evidence_id']:event['evidence_digest'] for event in document['events']}
                    if (set(sources)!={packet['input_evidence_id']}|set(expected) or packet['input_evidence_id'] in expected
                            or digest(document['events'])!=packet['events_digest'] or document['as_of']!=packet['as_of']
                            or len(events)!=review['result']['unique_event_count'] or document['missing_sources']!=result['missing_sources']
                            or any(sources[eid][0]['digest']!=value for eid,value in expected.items())):
                        raise AccessDenied('environment_source_binding_mismatch')
                    assets={};identities={};relationships={}
                    def entity(target,key,event):
                        item=target.setdefault(key,dict(id=key,evidence_state='reported',owner=None,source_verified=False,
                            event_count=0,first_event_time=event['event_time'],last_event_time=event['event_time'],references=set()))
                        item['event_count']+=1;item['references'].update(event['references'])
                        if at(event['event_time'])<at(item['first_event_time']): item['first_event_time']=event['event_time']
                        if at(event['event_time'])>at(item['last_event_time']): item['last_event_time']=event['event_time']
                        return item
                    for event in events:
                        for asset in {event['asset_id'],event['source_asset_id']}-{None}: entity(assets,asset,event)
                        if event['actor_id'] is not None: entity(identities,event['actor_id'],event)
                        if event['source_asset_id'] and event['source_asset_id']!=event['asset_id']:
                            key=(event['source_asset_id'],event['asset_id'])
                            link=relationships.setdefault(key,dict(source=key[0],target=key[1],kind='reported_event_path',
                                event_count=0,event_kinds=set(),references=set(),source_verified=False))
                            link['event_count']+=1;link['event_kinds'].add(event['kind']);link['references'].update(event['references'])
                    require(len(assets)<=128 and len(identities)<=128 and len(relationships)<=128,'environment_scope_requires_narrower_snapshot')
                    def records(values):
                        return [{key:sorted(value) if isinstance(value,set) else value for key,value in row.items()}
                                for _,row in sorted(values.items())]
                    result.update(status='bounded_historical_snapshot',source_bytes_checked=True,identifiers_included=True,
                        assets=records(assets),identities=records(identities),relationships=records(relationships))
        require(len(canonical(result))<=262144,'environment_profile_limit')
        _audit(conn,'environment.profile_content_read' if include_identifiers else 'environment.profile_metadata_read',p,case['id'])
        return dict(profile=result,digest=digest(result))
