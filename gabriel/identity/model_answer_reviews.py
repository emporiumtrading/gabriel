"""Append-only human review of a persisted Gabriel report answer."""
from uuid import uuid4

from psycopg.types.json import Jsonb

from gabriel.identity.case_workflow import text as analyst_text
from gabriel.identity.evidence_store import canonical
from gabriel.identity.model_answers import LABEL as ANSWER_LABEL, VERSION as ANSWER_VERSION
from gabriel.identity.model_evaluation import digest, validate_run
from gabriel.identity.model_protocol import decode
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, _audit, connection, identifier


ROLES = {'owner','admin','analyst'}
MAX_REVISIONS = 1024
MAX_HISTORY = 100


def _answer(service, conn, p, case_id, evidence_id, *, lock=False):
    case = service._case(conn,p,case_id)
    evidence_id = identifier(evidence_id)
    evidence = service._evidence(conn,p,evidence_id)
    query = """SELECT r.reservation_id,i.created_by,i.ingestion_id,i.normalized_evidence_id,
            i.input_digest,i.configuration_digest,i.payload_digest,i.coordinator_run_id
        FROM gabriel_identity.model_answer_receipts r
        JOIN gabriel_identity.model_answer_intents i
          ON (i.organization_id,i.reservation_id)=(r.organization_id,r.reservation_id)
        WHERE r.organization_id=%s AND r.case_id=%s AND r.evidence_id=%s"""
    if lock:
        query += ' FOR UPDATE OF i'
    staged = conn.execute(query,(p.organization_id,case['id'],evidence_id)).fetchone()
    if not staged:
        raise AccessDenied('model_report_answer_not_accessible')
    if (evidence['source_kind']!='model_generated_text' or evidence['parser_version']!='model-json-v1'
            or evidence['ingestion_id']!=staged['ingestion_id']
            or evidence['case_id']!=case['id']
            or evidence['acquired_by']!=staged['created_by']
            or evidence['parent_id']!=staged['normalized_evidence_id']
            or evidence['digest']!=staged['payload_digest']
            or evidence['source_label']!=ANSWER_LABEL):
        raise AccessDenied('model_report_answer_binding_invalid')
    raw=service._verify(conn,evidence)
    payload=decode(raw)
    if (not isinstance(payload,dict) or set(payload)!={'version','result','local_manifest'}
            or payload['version']!=ANSWER_VERSION or digest(payload)!=staged['payload_digest']):
        raise AccessDenied('model_report_answer_payload_invalid')
    result=payload['result']
    manifest=payload['local_manifest']
    if (not isinstance(result,dict) or result.get('origin')!='live_provider'
            or result.get('input_sha256')!=staged['input_digest']
            or result.get('configuration_sha256')!=staged['configuration_digest']
            or not isinstance(manifest,dict) or not isinstance(manifest.get('lineage'),dict)):
        raise AccessDenied('model_report_answer_digest_invalid')
    lineage=manifest['lineage']
    packet=dict(case_id='typed-assessment',input_sha256=staged['input_digest'],
                observations=[dict(id=ref) for ref in lineage])
    validate_run(result,packet)
    if result['decision']['requested_actions']:
        raise AccessDenied('model_report_answer_requested_action')
    normalized=service._evidence(conn,p,staged['normalized_evidence_id'])
    source_rows={normalized['id']:normalized}
    expected={}
    for reference,source_info in lineage.items():
        if (not isinstance(reference,str) or not isinstance(source_info,dict)
                or not isinstance(source_info.get('evidence_digest'),str)):
            raise AccessDenied('model_report_answer_lineage_invalid')
        source_id=identifier(source_info.get('evidence_id'))
        if source_id in expected and expected[source_id]!=source_info['evidence_digest']:
            raise AccessDenied('model_report_answer_lineage_conflict')
        expected[source_id]=source_info['evidence_digest']
        source_rows[source_id]=service._evidence(conn,p,source_id)
    for source_id,row in source_rows.items():
        if row['case_id']!=case['id'] or source_id in expected and row['digest']!=expected[source_id]:
            raise AccessDenied('model_report_answer_source_changed')
        if (row['source_kind']=='model_generated_text' or conn.execute(
                'SELECT 1 FROM gabriel_identity.model_answer_intents WHERE organization_id=%s AND ingestion_id=%s',
                (p.organization_id,row['ingestion_id'])).fetchone()):
            raise AccessDenied('model_report_answer_cannot_cite_model_answer')
        service._verify(conn,row)
    return dict(case_id=case['id'],run_id=staged['coordinator_run_id'],
        reservation_id=staged['reservation_id'],evidence_id=evidence['id'],author_id=staged['created_by'],
        answer_digest=digest(result),result=result,manifest=manifest)


def _history(conn,p,evidence_id):
    rows=conn.execute("""SELECT r.revision,r.reviewed_by,u.username,r.answer_digest,r.claim_verdicts,
            r.alternatives_adequate,r.contradictions_adequate,r.uncertainty_adequate,
            r.decision_justified,r.rationale,r.created_at
        FROM gabriel_identity.model_answer_review_revisions r
        JOIN gabriel_identity.users u
          ON (u.organization_id,u.id)=(r.organization_id,r.reviewed_by)
        WHERE r.organization_id=%s AND r.evidence_id=%s
        ORDER BY r.revision DESC LIMIT %s""",
        (p.organization_id,evidence_id,MAX_HISTORY+1)).fetchall()
    return rows[:MAX_HISTORY],len(rows)>MAX_HISTORY


def get(service,token,case_id,evidence_id):
    with connection(service._dsn) as conn:
        p=service._human(conn,token,content=True)
        answer=_answer(service,conn,p,case_id,evidence_id)
        rows,truncated=_history(conn,p,answer['evidence_id'])
        latest=rows[0] if rows else None
        return dict(answer=answer,history=rows,history_truncated=truncated,
            current_revision=latest['revision'] if latest else 0,
            can_review=p.role in ROLES and p.user_id!=answer['author_id'],
            viewer_role=p.role,reviewer_id=p.user_id)


def submit(service,token,case_id,evidence_id,expected_revision,answer_digest,
           claim_verdicts,alternatives_adequate,contradictions_adequate,
           uncertainty_adequate,decision_justified,rationale,request_id):
    if type(expected_revision) is not int or not 0<=expected_revision<MAX_REVISIONS:
        raise InvalidIdentityInput('invalid_model_review_revision')
    if any(type(value) is not bool for value in
           (alternatives_adequate,contradictions_adequate,uncertainty_adequate,decision_justified)):
        raise InvalidIdentityInput('invalid_model_review_verdict')
    if not isinstance(claim_verdicts,dict) or any(type(value) is not bool for value in claim_verdicts.values()):
        raise InvalidIdentityInput('invalid_model_claim_verdicts')
    rationale=analyst_text(rationale,1024)
    request_id=identifier(request_id)
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True,content=True)
        if p.role not in ROLES:
            raise AccessDenied('model_answer_review_not_permitted')
        answer=_answer(service,conn,p,case_id,evidence_id,lock=True)
        if p.user_id==answer['author_id']:
            raise AccessDenied('independent_model_reviewer_required')
        if answer['answer_digest']!=answer_digest:
            raise AccessDenied('model_answer_review_stale')
        claim_ids={claim['id'] for claim in answer['result']['decision']['claims']}
        if set(claim_verdicts)!=claim_ids:
            raise InvalidIdentityInput('incomplete_model_claim_review')
        request_digest=digest(dict(
            case_id=str(answer['case_id']),evidence_id=str(answer['evidence_id']),
            expected_revision=expected_revision,answer_digest=answer_digest,
            claim_verdicts=claim_verdicts,alternatives_adequate=alternatives_adequate,
            contradictions_adequate=contradictions_adequate,
            uncertainty_adequate=uncertainty_adequate,decision_justified=decision_justified,
            rationale=rationale))
        prior=conn.execute("""SELECT revision,request_digest
            FROM gabriel_identity.model_answer_review_revisions
            WHERE organization_id=%s AND evidence_id=%s AND reviewed_by=%s AND request_id=%s""",
            (p.organization_id,answer['evidence_id'],p.user_id,request_id)).fetchone()
        if prior:
            if prior['request_digest']!=request_digest:
                raise AccessDenied('model_answer_review_request_conflict')
            return dict(revision=prior['revision'],evidence_id=str(answer['evidence_id']),
                        answer_digest=answer['answer_digest'],replayed=True)
        latest=conn.execute("""SELECT COALESCE(max(revision),0) AS revision
            FROM gabriel_identity.model_answer_review_revisions
            WHERE organization_id=%s AND evidence_id=%s""",
            (p.organization_id,answer['evidence_id'])).fetchone()['revision']
        if latest!=expected_revision or latest>=MAX_REVISIONS:
            raise AccessDenied('model_answer_review_revision_conflict')
        revision=latest+1
        conn.execute("""INSERT INTO gabriel_identity.model_answer_review_revisions
            (organization_id,id,case_id,reservation_id,run_id,evidence_id,revision,reviewed_by,
             answer_digest,claim_verdicts,alternatives_adequate,contradictions_adequate,
             uncertainty_adequate,decision_justified,rationale,request_id,request_digest)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (p.organization_id,uuid4(),answer['case_id'],answer['reservation_id'],
             answer['run_id'],answer['evidence_id'],revision,p.user_id,answer['answer_digest'],
             Jsonb(claim_verdicts),alternatives_adequate,contradictions_adequate,
             uncertainty_adequate,decision_justified,rationale,request_id,request_digest))
        _audit(conn,'model_answer.review_recorded',p,answer['evidence_id'])
        return dict(revision=revision,evidence_id=str(answer['evidence_id']),
                    answer_digest=answer['answer_digest'])
