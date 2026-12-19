"""Audited ownership and evidence-linked analyst comments; never grants authority or learned truth."""
from uuid import uuid4
from gabriel.identity.cases import iso
from gabriel.identity.service import AccessDenied,InvalidIdentityInput,_audit,connection,identifier


def text(value,limit):
    if not isinstance(value,str) or not 1<=len(value.strip())<=limit or any(ord(c)<32 or ord(c)==127 for c in value):
        raise InvalidIdentityInput('invalid_investigation_text')
    try: value.encode('utf-8')
    except UnicodeError: raise InvalidIdentityInput('invalid_investigation_text') from None
    return value.strip()


def assignment_row(row):
    return dict(id=str(row['id']),case_id=str(row['case_id']),request_id=str(row['request_id']),sequence=row['sequence'],
        assigned_to=str(row['assigned_to']) if row['assigned_to'] else None,assigned_by=str(row['assigned_by']),created_at=iso(row['created_at']))


def assign_case(service,token,case_id,request_id,assigned_to):
    request_id=identifier(request_id)
    assigned_to=identifier(assigned_to) if assigned_to is not None else None
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True)
        case=service._case(conn,p,case_id,open_only=True)
        previous=conn.execute('''SELECT * FROM gabriel_identity.case_assignments
            WHERE organization_id=%s AND case_id=%s ORDER BY sequence DESC LIMIT 1''',(p.organization_id,case['id'])).fetchone()
        if p.role not in {'owner','admin'} and (assigned_to!=p.user_id or (previous and previous['assigned_to'] not in {None,p.user_id})):
            raise AccessDenied('assignment_not_permitted')
        if assigned_to:
            member=conn.execute('''SELECT m.role FROM gabriel_identity.memberships m JOIN gabriel_identity.users u
                ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
                WHERE m.organization_id=%s AND m.user_id=%s AND m.active AND u.active AND m.role IN ('owner','admin','analyst')''',
                (p.organization_id,assigned_to)).fetchone()
            if not member: raise AccessDenied('assignee_not_accessible')
        replay=conn.execute('''SELECT * FROM gabriel_identity.case_assignments
            WHERE organization_id=%s AND case_id=%s AND request_id=%s''',(p.organization_id,case['id'],request_id)).fetchone()
        if replay:
            if replay['assigned_to']!=assigned_to or replay['assigned_by']!=p.user_id: raise AccessDenied('assignment_request_conflict')
            return assignment_row(replay)
        sequence=previous['sequence']+1 if previous else 1
        if sequence>128: raise AccessDenied('case_assignment_limit')
        row=conn.execute('''INSERT INTO gabriel_identity.case_assignments
            (organization_id,id,case_id,request_id,sequence,assigned_to,assigned_by) VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *''',
            (p.organization_id,uuid4(),case['id'],request_id,sequence,assigned_to,p.user_id)).fetchone()
        _audit(conn,'case.assigned',p,case['id'])
        return assignment_row(row)


def add_question(service,token,case_id,request_id,question):
    question,request_id=text(question,512),identifier(request_id)
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True)
        case=service._case(conn,p,case_id,open_only=True)
        row=conn.execute('''SELECT * FROM gabriel_identity.case_questions
            WHERE organization_id=%s AND case_id=%s AND request_id=%s''',(p.organization_id,case['id'],request_id)).fetchone()
        if row:
            if row['question']!=question or row['created_by']!=p.user_id: raise AccessDenied('question_request_conflict')
            return str(row['id'])
        count=conn.execute('SELECT count(*) AS n FROM gabriel_identity.case_questions WHERE organization_id=%s AND case_id=%s',
            (p.organization_id,case['id'])).fetchone()['n']
        if count>=64: raise AccessDenied('case_question_limit')
        question_id=uuid4()
        conn.execute('''INSERT INTO gabriel_identity.case_questions
            (organization_id,id,case_id,request_id,question,created_by) VALUES (%s,%s,%s,%s,%s,%s)''',
            (p.organization_id,question_id,case['id'],request_id,question,p.user_id))
        _audit(conn,'case.question_added',p,case['id'])
        return str(question_id)


def answer_question(service,token,case_id,question_id,evidence_id,answer):
    answer,question_id,evidence_id=text(answer,1024),identifier(question_id),identifier(evidence_id)
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True)
        case=service._case(conn,p,case_id,open_only=True)
        question=conn.execute('''SELECT id FROM gabriel_identity.case_questions
            WHERE organization_id=%s AND case_id=%s AND id=%s''',(p.organization_id,case['id'],question_id)).fetchone()
        if not question: raise AccessDenied('question_not_accessible')
        evidence=service._evidence(conn,p,evidence_id)
        if evidence['case_id']!=case['id']: raise AccessDenied('case_evidence_not_accessible')
        service._verify(conn,evidence)
        row=conn.execute('''SELECT * FROM gabriel_identity.case_question_answers
            WHERE organization_id=%s AND question_id=%s''',(p.organization_id,question_id)).fetchone()
        if row:
            if row['answer']!=answer or row['evidence_id']!=evidence_id or row['answered_by']!=p.user_id: raise AccessDenied('answer_already_recorded')
            return {'question_id':str(question_id),'state':'human_answer_supplied','source_verified':False}
        conn.execute('''INSERT INTO gabriel_identity.case_question_answers
            (organization_id,question_id,case_id,evidence_id,answer,answered_by) VALUES (%s,%s,%s,%s,%s,%s)''',
            (p.organization_id,question_id,case['id'],evidence_id,answer,p.user_id))
        _audit(conn,'case.question_answered',p,case['id'])
        return {'question_id':str(question_id),'state':'human_answer_supplied','source_verified':False}


def case_workflow(service,token,case_id):
    with connection(service._dsn) as conn:
        p=service._human(conn,token)
        case=service._case(conn,p,case_id)
        assignments=conn.execute('''SELECT * FROM gabriel_identity.case_assignments
            WHERE organization_id=%s AND case_id=%s ORDER BY sequence LIMIT 129''',(p.organization_id,case['id'])).fetchall()
        questions=conn.execute('''SELECT q.*,a.answer,a.evidence_id,a.answered_by,a.created_at AS answered_at
            FROM gabriel_identity.case_questions q LEFT JOIN gabriel_identity.case_question_answers a
            ON (a.organization_id,a.case_id,a.question_id)=(q.organization_id,q.case_id,q.id)
            WHERE q.organization_id=%s AND q.case_id=%s ORDER BY q.created_at,q.id LIMIT 65''',(p.organization_id,case['id'])).fetchall()
        if len(assignments)>128 or len(questions)>64: raise AccessDenied('case_workflow_limit')
        current=assignment_row(assignments[-1]) if assignments else None
        if current and current['assigned_to']:
            member=conn.execute('''SELECT m.active,m.role,u.active AS user_active FROM gabriel_identity.memberships m
                JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
                WHERE m.organization_id=%s AND m.user_id=%s''',(p.organization_id,identifier(current['assigned_to']))).fetchone()
            current['assignee_active']=bool(member and member['active'] and member['user_active'] and member['role']!='viewer')
        return dict(case_id=str(case['id']),assignment=current,assignment_history=[assignment_row(row) for row in assignments],
            questions=[dict(id=str(row['id']),question=row['question'],created_by=str(row['created_by']),created_at=iso(row['created_at']),
                state='human_answer_supplied' if row['answer'] is not None else 'open',answer=row['answer'],
                evidence_id=str(row['evidence_id']) if row['evidence_id'] else None,answered_by=str(row['answered_by']) if row['answered_by'] else None,
                answered_at=iso(row['answered_at']),source_verified=False) for row in questions] if p.role!='viewer' else [],
            questions_restricted=p.role=='viewer',
            knowledge_status='analyst_comments_not_validated_memory',assignment_grants_authority=False)


TRIAGE_CHOICES = {
    'priority': ('unknown','routine','elevated','urgent'),
    'exposure': ('unknown','limited','broad'),
    'confidence': ('unknown','low','medium','high'),
}


def triage_state(service,token,case_id):
    with connection(service._dsn) as conn:
        p=service._human(conn,token,content=True)
        case=service._case(conn,p,case_id)
        latest=conn.execute('''SELECT * FROM gabriel_identity.case_triage
            WHERE organization_id=%s AND case_id=%s ORDER BY revision DESC LIMIT 1''',
            (p.organization_id,case['id'])).fetchone()
        return latest,case['state']=='open' and _may_triage(conn,p,case['id'])


def _may_triage(conn,p,case_id):
    if p.role in {'owner','admin'}:
        return True
    assigned=conn.execute('''SELECT assigned_to FROM gabriel_identity.case_assignments
        WHERE organization_id=%s AND case_id=%s ORDER BY sequence DESC LIMIT 1''',
        (p.organization_id,case_id)).fetchone()
    return bool(assigned and assigned['assigned_to']==p.user_id and p.role=='analyst')


def record_triage(service,token,case_id,revision,evidence_id,priority,exposure,confidence,rationale):
    if type(revision) is not int or not 0<=revision<128:
        raise InvalidIdentityInput('invalid_triage_revision')
    selected=(priority,exposure,confidence)
    if any(value not in allowed for value,allowed in zip(selected,TRIAGE_CHOICES.values())):
        raise InvalidIdentityInput('invalid_triage_choice')
    rationale=text(rationale,400)
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True)
        case=service._case(conn,p,case_id,open_only=True)
        if not _may_triage(conn,p,case['id']):
            raise AccessDenied('triage_not_permitted')
        latest=conn.execute('''SELECT COALESCE(max(revision),0) AS revision FROM gabriel_identity.case_triage
            WHERE organization_id=%s AND case_id=%s''',(p.organization_id,case['id'])).fetchone()['revision']
        if latest!=revision:
            raise AccessDenied('triage_record_changed')
        evidence=service._evidence(conn,p,evidence_id)
        if evidence['case_id']!=case['id'] or evidence['state']!='ready' or service._disposition(conn,evidence):
            raise AccessDenied('triage_evidence_not_available')
        conn.execute('''INSERT INTO gabriel_identity.case_triage
            (organization_id,case_id,revision,assessed_by,evidence_id,priority,exposure,confidence,rationale)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
            (p.organization_id,case['id'],latest+1,p.user_id,evidence['id'],priority,exposure,confidence,rationale))
        _audit(conn,'case.triage_recorded',p,case['id'])


CASE_ASSOCIATION_CONFIDENCE=('unassessed','low','moderate','high')


def case_associations(service,token,case_id):
    with connection(service._dsn) as conn:
        p=service._admin(conn,token)
        case=service._case(conn,p,case_id)
        rows=conn.execute("""SELECT x.* FROM (
              SELECT DISTINCT ON (case_a,case_b) case_a,case_b,evidence_a,evidence_b,
                revision,state,rationale,created_at,reviewer_id,review_confidence
              FROM gabriel_identity.case_associations
              WHERE organization_id=%s AND (case_a=%s OR case_b=%s)
              ORDER BY case_a,case_b,revision DESC
            ) x ORDER BY created_at DESC,case_a,case_b LIMIT 21""",
            (p.organization_id,case['id'],case['id'])).fetchall()
        return rows[:20],len(rows)>20


def organization_case_association_candidates(service,token):
    """Read current human-recorded candidate links for the privileged operations view."""
    with connection(service._dsn) as conn:
        p=service._admin(conn,token)
        rows=conn.execute("""SELECT x.case_a,x.case_b,x.evidence_a,x.evidence_b,x.revision,
                x.created_at,x.reviewer_id,x.review_confidence,x.rationale,
                a.title AS title_a,b.title AS title_b
            FROM (
              SELECT DISTINCT ON (case_a,case_b) case_a,case_b,evidence_a,evidence_b,
                revision,state,created_at,reviewer_id,review_confidence,rationale
              FROM gabriel_identity.case_associations
              WHERE organization_id=%s
              ORDER BY case_a,case_b,revision DESC
            ) x
            JOIN gabriel_identity.cases a ON (a.organization_id,a.id)=(%s,x.case_a)
            JOIN gabriel_identity.cases b ON (b.organization_id,b.id)=(%s,x.case_b)
            WHERE x.state='candidate' AND a.purpose='investigation' AND b.purpose='investigation'
            ORDER BY x.created_at DESC,x.case_a,x.case_b LIMIT 21""",
            (p.organization_id,p.organization_id,p.organization_id)).fetchall()
        _audit(conn,'operations.case_association_candidates_read',p)
        return rows[:20],len(rows)>20


def exact_evidence_overlap_candidates(service,token,case_id):
    """List verified same-byte evidence in other investigation cases; infer no relationship."""
    from gabriel.identity.evidence_store import EvidenceError

    visible=[]
    with connection(service._dsn) as conn:
        p=service._admin(conn,token)
        case=service._case(conn,p,case_id)
        if case['purpose']!='investigation':
            raise AccessDenied('investigation_case_required')
        rows=conn.execute('''SELECT a.id AS local_evidence,b.case_id AS other_case,
                oc.title AS other_title,b.id AS other_evidence,a.byte_length
            FROM gabriel_identity.evidence_objects a
            JOIN gabriel_identity.evidence_objects b ON
                (b.organization_id,b.digest,b.byte_length)=(a.organization_id,a.digest,a.byte_length)
            JOIN gabriel_identity.cases oc ON (oc.organization_id,oc.id)=(b.organization_id,b.case_id)
            WHERE a.organization_id=%s AND a.case_id=%s AND a.state='ready'
                AND b.case_id<>a.case_id AND b.state='ready' AND oc.purpose='investigation'
            ORDER BY a.id,b.case_id,b.id LIMIT 21''',(p.organization_id,case['id'])).fetchall()
        verified={}
        for row in rows:
            try:
                local=service._evidence(conn,p,row['local_evidence'])
                remote=service._evidence(conn,p,row['other_evidence'])
                other=service._case(conn,p,row['other_case'])
                if (other['purpose']!='investigation' or local['case_id']!=case['id']
                        or remote['case_id']!=other['id']):
                    continue
                for item in (local,remote):
                    if item['id'] not in verified:
                        verified[item['id']]=service._verify(conn,item)
                if verified[local['id']]!=verified[remote['id']]:
                    continue
                service._custody(conn,p,local,'accessed')
                service._custody(conn,p,remote,'accessed')
                visible.append(dict(local_evidence=str(local['id']),other_case=str(other['id']),
                    other_title=other['title'],other_evidence=str(remote['id']),byte_length=row['byte_length'],
                    meaning='verified_same_bytes_relationship_not_assessed'))
            except EvidenceError:
                continue
        _audit(conn,'case.exact_evidence_overlap_reviewed',p,case['id'])
        return visible[:20],len(rows)>20


def record_case_association(service,token,case_id,other_case_id,local_evidence,other_evidence,revision,state,rationale,review_confidence='unassessed'):
    if (type(revision) is not int or not 0<=revision<64 or state not in ('candidate','withdrawn')
            or review_confidence not in CASE_ASSOCIATION_CONFIDENCE
            or state=='withdrawn' and review_confidence!='unassessed'):
        raise InvalidIdentityInput('invalid_case_association')
    ids=(identifier(case_id),identifier(other_case_id))
    refs=(identifier(local_evidence),identifier(other_evidence))
    if ids[0]==ids[1] or refs[0]==refs[1]:
        raise AccessDenied('distinct_case_artifacts_required')
    rationale=text(rationale,400)
    case_a,case_b=sorted(ids)
    evidence_a,evidence_b=refs if ids[0]==case_a else refs[::-1]
    with connection(service._dsn) as conn:
        p=service._admin(conn,token)
        for ref in (case_a,case_b):
            service._case(conn,p,ref)
        prior=conn.execute("""SELECT revision,state,evidence_a,evidence_b FROM gabriel_identity.case_associations
            WHERE organization_id=%s AND case_a=%s AND case_b=%s ORDER BY revision DESC LIMIT 1""",
            (p.organization_id,case_a,case_b)).fetchone()
        if revision!=(prior['revision'] if prior else 0):
            raise AccessDenied('case_association_changed')
        if state=='withdrawn':
            if not prior or prior['state']!='candidate' or (evidence_a,evidence_b)!=(prior['evidence_a'],prior['evidence_b']):
                raise AccessDenied('case_association_not_withdrawable')
        else:
            checked={ref:service._evidence(conn,p,ref) for ref in sorted(refs)}
            for case_ref,evidence_ref in ((case_a,evidence_a),(case_b,evidence_b)):
                item=checked[evidence_ref]
                if item['case_id']!=case_ref or item['state']!='ready' or service._disposition(conn,item):
                    raise AccessDenied('case_association_evidence_not_available')
        conn.execute("""INSERT INTO gabriel_identity.case_associations
            (organization_id,case_a,case_b,revision,evidence_a,evidence_b,reviewer_id,state,rationale,review_confidence)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (p.organization_id,case_a,case_b,revision+1,evidence_a,evidence_b,p.user_id,state,rationale,review_confidence))
        _audit(conn,'case.association_'+state,p,case_a)
        _audit(conn,'case.association_'+state,p,case_b)


def escalation_reviewers(service,token,case_id):
    with connection(service._dsn) as conn:
        p=service._human(conn,token,content=True)
        case=service._case(conn,p,case_id)
        if case['state']!='open' or not _may_triage(conn,p,case['id']):
            return []
        return conn.execute("""SELECT u.id,u.username FROM gabriel_identity.memberships m
            JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
            WHERE m.organization_id=%s AND m.user_id<>%s AND m.active AND u.active AND m.role IN ('owner','admin')
            ORDER BY u.username LIMIT 50""",(p.organization_id,p.user_id)).fetchall()


ESCALATION_WINDOWS=((15,'15 minutes'),(60,'1 hour'),(240,'4 hours'),(1440,'24 hours'))

# An optional human target takes precedence. The fallback is only a workbench
# reminder and must never be reported as a target agreed by the reviewer.
REMINDER_MINUTES = "CASE t.priority WHEN 'urgent' THEN 15 WHEN 'elevated' THEN 60 ELSE 1440 END"
REMINDER_DUE = f"f.created_at + COALESCE(f.review_minutes, {REMINDER_MINUTES}) * interval '1 minute'"


def submit_finding_escalation(service,token,case_id,triage_revision,reviewer_id,rationale,next_step,*,review_minutes=None):
    if type(triage_revision) is not int or not 1<=triage_revision<=128:
        raise InvalidIdentityInput('invalid_triage_revision')
    if review_minutes is not None and (type(review_minutes) is not int or review_minutes not in dict(ESCALATION_WINDOWS)):
        raise InvalidIdentityInput('invalid_escalation_review_window')
    reviewer_id,rationale,next_step=identifier(reviewer_id),text(rationale,400),text(next_step,300)
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True)
        case=service._case(conn,p,case_id,open_only=True)
        if not _may_triage(conn,p,case['id']) or reviewer_id==p.user_id:
            raise AccessDenied('escalation_not_permitted')
        reviewer=conn.execute("""SELECT 1 FROM gabriel_identity.memberships m
            JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
            WHERE m.organization_id=%s AND m.user_id=%s AND m.active AND u.active AND m.role IN ('owner','admin')""",
            (p.organization_id,reviewer_id)).fetchone()
        if not reviewer:
            raise AccessDenied('escalation_reviewer_not_eligible')
        latest=conn.execute("""SELECT revision,evidence_id FROM gabriel_identity.case_triage
            WHERE organization_id=%s AND case_id=%s ORDER BY revision DESC LIMIT 1""",
            (p.organization_id,case['id'])).fetchone()
        if not latest or latest['revision']!=triage_revision:
            raise AccessDenied('triage_record_changed')
        previous=conn.execute("""SELECT id,reviewer_id,requester_id,rationale,next_step,review_minutes FROM gabriel_identity.finding_escalations
            WHERE organization_id=%s AND case_id=%s AND triage_revision=%s""",
            (p.organization_id,case['id'],triage_revision)).fetchone()
        if previous:
            if tuple(previous[k] for k in ('reviewer_id','requester_id','rationale','next_step','review_minutes'))!=(
                    reviewer_id,p.user_id,rationale,next_step,review_minutes):
                raise AccessDenied('triage_already_escalated')
            return str(previous['id'])
        source=service._evidence(conn,p,latest['evidence_id'])
        service._verify(conn,source)
        item_id=uuid4()
        conn.execute("""INSERT INTO gabriel_identity.finding_escalations
            (organization_id,id,case_id,triage_revision,requester_id,reviewer_id,rationale,next_step,review_minutes)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (p.organization_id,item_id,case['id'],triage_revision,p.user_id,reviewer_id,rationale,next_step,review_minutes))
        conn.execute("""INSERT INTO gabriel_identity.finding_escalation_assignments
            (organization_id,escalation_id,revision,reviewer_id,recorded_by,created_at)
            SELECT organization_id,id,1,reviewer_id,requester_id,created_at FROM gabriel_identity.finding_escalations
            WHERE organization_id=%s AND id=%s""",(p.organization_id,item_id))
        _audit(conn,'case.finding_escalated',p,item_id)
        return str(item_id)


# Both views resolve the same append-only revision, not the original reviewer.
CURRENT_ASSIGNMENT = """
            JOIN LATERAL (
                SELECT revision,reviewer_id FROM gabriel_identity.finding_escalation_assignments
                WHERE organization_id=f.organization_id AND escalation_id=f.id
                ORDER BY revision DESC LIMIT 1
            ) assignment ON true
"""


def finding_escalations(service,token):
    with connection(service._dsn) as conn:
        p=service._human(conn,token,content=True)
        rows=conn.execute(f"""SELECT queue.*,
                (queue.decision IS NULL AND COALESCE(queue.review_due_at<=statement_timestamp(),false)) AS overdue,
                (queue.decision IS NULL AND queue.reminder_at<=statement_timestamp()) AS reminder_due,
                (queue.decision IS NULL AND NOT queue.reviewer_eligible) AS reviewer_unavailable
            FROM (SELECT f.id,c.title,t.priority,assignment.reviewer_id,assignment.revision AS assignment_revision,
                reviewer.username AS reviewer_name,f.created_at,d.decision,
                (m.active AND reviewer.active AND m.role IN ('owner','admin')) AS reviewer_eligible,
                f.created_at+f.review_minutes*interval '1 minute' AS review_due_at, {REMINDER_DUE} AS reminder_at
              FROM gabriel_identity.finding_escalations f JOIN gabriel_identity.cases c
                ON (c.organization_id,c.id)=(f.organization_id,f.case_id)
              JOIN gabriel_identity.case_triage t
                ON (t.organization_id,t.case_id,t.revision)=(f.organization_id,f.case_id,f.triage_revision)
              {CURRENT_ASSIGNMENT}
              JOIN gabriel_identity.users reviewer ON (reviewer.organization_id,reviewer.id)=(f.organization_id,assignment.reviewer_id)
              JOIN gabriel_identity.memberships m ON (m.organization_id,m.user_id)=(f.organization_id,assignment.reviewer_id)
              LEFT JOIN gabriel_identity.finding_escalation_decisions d ON (d.organization_id,d.escalation_id)=(f.organization_id,f.id)
              WHERE f.organization_id=%s AND (%s OR f.requester_id=%s)) queue
            ORDER BY (queue.decision IS NOT NULL),
              CASE queue.priority WHEN 'urgent' THEN 0 WHEN 'elevated' THEN 1
                WHEN 'routine' THEN 2 ELSE 3 END,
              overdue DESC,reviewer_unavailable DESC,queue.review_due_at ASC NULLS LAST,
              queue.created_at DESC,queue.id LIMIT 51""",
            (p.organization_id,p.role in {'owner','admin'},p.user_id)).fetchall()
        return rows[:50],len(rows)>50


def _finding_escalation(conn,p,item_id):
    row=conn.execute(f"""SELECT f.*,c.title,c.state AS case_state,t.evidence_id,t.priority,t.exposure,t.confidence,
              assignment.revision AS assignment_revision,assignment.reviewer_id AS effective_reviewer_id,
              original.username AS original_reviewer_name,
              t.rationale AS triage_rationale,reviewer.username AS reviewer_name,(m.active AND reviewer.active
                AND m.role IN ('owner','admin')) AS reviewer_eligible,
              d.decision,d.rationale AS decision_rationale,d.created_at AS decided_at,
              f.created_at+f.review_minutes*interval '1 minute' AS review_due_at,
              {REMINDER_DUE} AS reminder_at,
              (d.decision IS NULL AND {REMINDER_DUE}<=statement_timestamp()) AS reminder_due,
              (d.decision IS NULL AND COALESCE(f.created_at+f.review_minutes*interval '1 minute'<=statement_timestamp(),false)) AS overdue
            FROM gabriel_identity.finding_escalations f
            JOIN gabriel_identity.cases c ON (c.organization_id,c.id)=(f.organization_id,f.case_id)
            JOIN gabriel_identity.case_triage t ON (t.organization_id,t.case_id,t.revision)=(f.organization_id,f.case_id,f.triage_revision)
            {CURRENT_ASSIGNMENT}
            JOIN gabriel_identity.users original ON (original.organization_id,original.id)=(f.organization_id,f.reviewer_id)
            JOIN gabriel_identity.users reviewer ON (reviewer.organization_id,reviewer.id)=(f.organization_id,assignment.reviewer_id)
            JOIN gabriel_identity.memberships m ON (m.organization_id,m.user_id)=(f.organization_id,assignment.reviewer_id)
            LEFT JOIN gabriel_identity.finding_escalation_decisions d ON (d.organization_id,d.escalation_id)=(f.organization_id,f.id)
            WHERE f.organization_id=%s AND f.id=%s AND (%s OR f.requester_id=%s)""",
            (p.organization_id,item_id,p.role in {'owner','admin'},p.user_id)).fetchone()
    if not row:
        raise AccessDenied('escalation_not_accessible')
    row['may_decide']=p.role in {'owner','admin'} and row['effective_reviewer_id']==p.user_id and row['reviewer_eligible'] and not row['decision']
    row['may_reassign']=(p.role in {'owner','admin'} and not row['reviewer_eligible'] and not row['decision']
        and row['assignment_revision']<32)
    return row


def _replacement_reviewers(conn,p,row):
    return conn.execute("""SELECT u.id,u.username FROM gabriel_identity.memberships m
        JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
        WHERE m.organization_id=%s AND m.user_id NOT IN (%s,%s,%s)
          AND m.active AND u.active AND m.role IN ('owner','admin')
        ORDER BY u.username LIMIT 50""",
        (p.organization_id,p.user_id,row['requester_id'],row['effective_reviewer_id'])).fetchall()


def read_finding_escalation(service,token,item_id):
    with connection(service._dsn) as conn:
        p=service._human(conn,token,content=True)
        row=_finding_escalation(conn,p,identifier(item_id))
        row['replacement_reviewers']=_replacement_reviewers(conn,p,row) if row['may_reassign'] else []
        row['reassignments']=conn.execute("""SELECT a.revision,reviewer.username AS reviewer_name,
            actor.username AS recorded_by,a.rationale,a.created_at FROM gabriel_identity.finding_escalation_assignments a
            JOIN gabriel_identity.users reviewer ON (reviewer.organization_id,reviewer.id)=(a.organization_id,a.reviewer_id)
            JOIN gabriel_identity.users actor ON (actor.organization_id,actor.id)=(a.organization_id,a.recorded_by)
            WHERE a.organization_id=%s AND a.escalation_id=%s AND a.revision>1 ORDER BY a.revision""",
            (p.organization_id,row['id'])).fetchall()
        return row


def _assignment_revision(value):
    if type(value) is not int or not 1<=value<=32:
        raise InvalidIdentityInput('invalid_escalation_assignment_revision')
    return value


def reassign_finding_reviewer(service,token,item_id,expected_revision,reviewer_id,rationale):
    item_id,reviewer_id,rationale=identifier(item_id),identifier(reviewer_id),text(rationale,400)
    expected_revision=_assignment_revision(expected_revision)
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True)
        if p.role not in {'owner','admin'}:
            raise AccessDenied('escalation_reassignment_not_permitted')
        # _human holds the organization lock shared with membership changes and other reviews.
        row=_finding_escalation(conn,p,item_id)
        if not row['may_reassign'] or expected_revision!=row['assignment_revision']:
            raise AccessDenied('escalation_reassignment_not_permitted')
        if reviewer_id in (p.user_id,row['requester_id'],row['effective_reviewer_id']):
            raise AccessDenied('escalation_reviewer_not_eligible')
        replacement=conn.execute("""SELECT 1 FROM gabriel_identity.memberships m
            JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
            WHERE m.organization_id=%s AND m.user_id=%s AND m.active AND u.active AND m.role IN ('owner','admin')""",
            (p.organization_id,reviewer_id)).fetchone()
        if not replacement:
            raise AccessDenied('escalation_reviewer_not_eligible')
        conn.execute("""INSERT INTO gabriel_identity.finding_escalation_assignments
            (organization_id,escalation_id,revision,reviewer_id,recorded_by,rationale)
            VALUES (%s,%s,%s,%s,%s,%s)""",(p.organization_id,item_id,expected_revision+1,reviewer_id,p.user_id,rationale))
        _audit(conn,'case.escalation_reviewer_reassigned',p,item_id)


def decide_finding_escalation(service,token,item_id,decision,rationale,*,expected_revision=1):
    if decision not in ('acknowledged','declined'):
        raise InvalidIdentityInput('invalid_escalation_decision')
    item_id,rationale=identifier(item_id),text(rationale,400)
    expected_revision=_assignment_revision(expected_revision)
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True)
        row=_finding_escalation(conn,p,item_id)
        if not row['may_decide'] or expected_revision!=row['assignment_revision']:
            raise AccessDenied('escalation_decision_not_permitted')
        result=conn.execute("""INSERT INTO gabriel_identity.finding_escalation_decisions
            (organization_id,escalation_id,reviewer_id,decision,rationale,assignment_revision) VALUES (%s,%s,%s,%s,%s,%s)
            ON CONFLICT (organization_id,escalation_id) DO NOTHING RETURNING escalation_id""",
            (p.organization_id,item_id,p.user_id,decision,rationale,expected_revision)).fetchone()
        if not result:
            raise AccessDenied('escalation_already_decided')
        _audit(conn,'case.escalation_'+decision,p,item_id)



def decide_routine_escalations(service,token,items,decision,rationale):
    """Atomically record up to ten routine decisions assigned to the caller."""
    if type(decision) is not str or decision not in {'acknowledged','declined'}:
        raise InvalidIdentityInput('invalid_routine_escalation_decision')
    if type(items) is not list or not 1<=len(items)<=10:
        raise InvalidIdentityInput('invalid_routine_escalation_batch')
    rationale=text(rationale,400)
    selected=[]
    for item in items:
        if type(item) is not dict or set(item)!={'id','assignment_revision'} or type(item['assignment_revision']) is not int:
            raise InvalidIdentityInput('invalid_routine_escalation_batch')
        item_id=identifier(item['id'])
        revision=_assignment_revision(item['assignment_revision'])
        if any(previous['id']==item_id for previous in selected):
            raise InvalidIdentityInput('invalid_routine_escalation_batch')
        selected.append(dict(id=item_id,assignment_revision=revision))
    with connection(service._dsn) as conn:
        p=service._human(conn,token,write=True)
        if p.role not in {'owner','admin'}:
            raise AccessDenied('routine_escalation_batch_not_permitted')
        rows=[]
        for item in selected:
            row=_finding_escalation(conn,p,item['id'])
            if (not row['may_decide'] or row['priority']!='routine' or row['reminder_due']
                    or row['assignment_revision']!=item['assignment_revision']):
                raise AccessDenied('routine_escalation_batch_item_changed')
            rows.append(row)
        for row in rows:
            result=conn.execute("""INSERT INTO gabriel_identity.finding_escalation_decisions
                (organization_id,escalation_id,reviewer_id,decision,rationale,assignment_revision)
                VALUES (%s,%s,%s,%s,%s,%s)
                ON CONFLICT (organization_id,escalation_id) DO NOTHING RETURNING escalation_id""",
                (p.organization_id,row['id'],p.user_id,decision,rationale,row['assignment_revision'])).fetchone()
            if not result:
                raise AccessDenied('routine_escalation_batch_item_changed')
            _audit(conn,'case.escalation_'+decision,p,row['id'])
    return len(rows)

def acknowledge_routine_escalations(service,token,items,rationale):
    return decide_routine_escalations(service,token,items,'acknowledged',rationale)

def compare_reported_artifact_indicators(service,token,case_id,input_id,other_case,other_input):
    """Compare two selected reports, without joining identities or returning raw indicators."""
    from gabriel.identity.evidence_store import EvidenceError
    from gabriel.identity.model_protocol import decode
    from gabriel.identity.specialist_analysis import validate_document

    cases=(identifier(case_id),identifier(other_case))
    manifests=(identifier(input_id),identifier(other_input))
    if cases[0]==cases[1] or manifests[0]==manifests[1]:
        raise AccessDenied('distinct_case_artifacts_required')
    with connection(service._dsn) as conn:
        p=service._admin(conn,token)
        for ref in sorted(cases):
            if service._case(conn,p,ref)['purpose']!='investigation':
                raise AccessDenied('investigation_case_required')
        selected={ref:service._evidence(conn,p,ref) for ref in sorted(manifests)}
        if any(selected[ref]['case_id']!=c for c,ref in zip(cases,manifests)):
            raise AccessDenied('case_artifact_not_accessible')
        reports=[]
        required={}
        for c,ref in zip(cases,manifests):
            _audit(conn,'evidence.cross_case_indicator_comparison',p,ref)
            try:
                raw=service._verify(conn,selected[ref])
            except EvidenceError:
                return ('unavailable',[])
            service._custody(conn,p,selected[ref],'accessed')
            if len(raw)>65536:
                return ('unsupported',[])
            try:
                parsed=decode(raw)
                validate_document(parsed,c)
            except (InvalidIdentityInput,ValueError,RecursionError):
                return ('unsupported',[])
            keys={}
            for fact in parsed['facts']:
                if fact['type']!='forensic_artifact':
                    continue
                data=fact['data']
                if data['state']!='present' or data['integrity']=='mismatch':
                    continue
                src=identifier(fact['evidence_id'])
                binding=(c,fact['evidence_digest'])
                if (src in manifests or (src in required and required[src]!=binding)):
                    return ('unavailable',[])
                required[src]=binding
                keys.setdefault((data['artifact_kind'],data['artifact_digest']),set()).add(str(src))
            reports.append(keys)
        if not all(reports):
            return ('unsupported',[])
        if len(required)>8:
            return ('unsupported',[])
        for src,(c,digest) in sorted(required.items()):
            row=service._evidence(conn,p,src)
            if row['case_id']!=c or row['digest']!=digest:
                return ('unavailable',[])
            _audit(conn,'evidence.cross_case_indicator_source_checked',p,src)
            try:
                service._verify(conn,row)
            except EvidenceError:
                return ('unavailable',[])
            service._custody(conn,p,row,'accessed')
        common=reports[0].keys() & reports[1].keys()
        if not common:
            return ('none',[])
        # Group results by kind so repeated facts cannot inflate the apparent number of sources.
        matches={}
        for key in sorted(common):
            item=matches.setdefault(key[0],dict(kind=key[0],count=0,local=set(),other=set()))
            item['count']+=1
            item['local'].update(reports[0][key])
            item['other'].update(reports[1][key])
        return ('candidate',[dict(v,local=sorted(v['local']),other=sorted(v['other'])) for v in matches.values()])

def compare_supplied_entity_keys(service,token,case_id,input_id,other_case,other_input):
    """Compare opaque supplied entity keys and verify their source receipts; assert no identity match."""
    from gabriel.identity.evidence_store import EvidenceError
    from gabriel.identity.model_protocol import decode
    from gabriel.identity.specialist_analysis import validate_document

    cases=(identifier(case_id),identifier(other_case))
    manifests=(identifier(input_id),identifier(other_input))
    if cases[0]==cases[1] or manifests[0]==manifests[1]:
        raise AccessDenied('distinct_case_artifacts_required')
    with connection(service._dsn) as conn:
        p=service._admin(conn,token)
        for ref in sorted(cases):
            if service._case(conn,p,ref)['purpose']!='investigation':
                raise AccessDenied('investigation_case_required')
        selected={ref:service._evidence(conn,p,ref) for ref in sorted(manifests)}
        if any(selected[ref]['case_id']!=c for c,ref in zip(cases,manifests)):
            raise AccessDenied('case_artifact_not_accessible')
        reports=[]
        required={}
        for c,ref in zip(cases,manifests):
            _audit(conn,'evidence.cross_case_entity_key_comparison',p,ref)
            try:
                raw=service._verify(conn,selected[ref])
            except EvidenceError:
                return ('unavailable',[])
            service._custody(conn,p,selected[ref],'accessed')
            if len(raw)>65536:
                return ('unsupported',[])
            try:
                parsed=decode(raw)
                validate_document(parsed,c)
            except (InvalidIdentityInput,ValueError,RecursionError):
                return ('unsupported',[])
            keys={}
            for fact in parsed['facts']:
                entity=fact.get('entity_id')
                if entity is None:
                    continue
                src=identifier(fact['evidence_id'])
                binding=(c,fact['evidence_digest'])
                if (src in manifests or (src in required and required[src]!=binding)):
                    return ('unavailable',[])
                required[src]=binding
                item=keys.setdefault((fact['type'],str(entity)),dict(refs=set(),times=[]))
                item['refs'].add(str(src))
                item['times'].append(fact['event_time'])
            reports.append(keys)
        if not all(reports):
            return ('unsupported',[])
        if len(required)>8:
            return ('unsupported',[])
        for src,(c,digest) in sorted(required.items()):
            row=service._evidence(conn,p,src)
            if row['case_id']!=c or row['digest']!=digest:
                return ('unavailable',[])
            _audit(conn,'evidence.cross_case_entity_key_source_checked',p,src)
            try:
                service._verify(conn,row)
            except EvidenceError:
                return ('unavailable',[])
            service._custody(conn,p,row,'accessed')
        common=reports[0].keys() & reports[1].keys()
        if not common:
            return ('none',[])
        matches={}
        for kind,entity_key in sorted(common):
            local,other=reports[0][(kind,entity_key)],reports[1][(kind,entity_key)]
            item=matches.setdefault(kind,dict(kind=kind,count=0,local=set(),other=set(),local_times=[],other_times=[]))
            item['count']+=1
            item['local'].update(local['refs'])
            item['other'].update(other['refs'])
            item['local_times'].extend(local['times'])
            item['other_times'].extend(other['times'])
        rows=[]
        for item in matches.values():
            rows.append(dict(kind=item['kind'],count=item['count'],local=sorted(item['local']),other=sorted(item['other']),
                first_local=min(item['local_times']),last_local=max(item['local_times']),
                first_other=min(item['other_times']),last_other=max(item['other_times'])))
        return ('candidate',rows)



def _correlation_keys(fact):
    """Keep opaque keys in typed namespaces. Never infer transitive equivalence."""
    kind, data, entity = fact['type'], fact['data'], fact['entity_id']
    if entity:
        yield ('entity',kind,entity)
        if kind in {'identity_session','identity_token','identity_lifecycle','identity_oauth','identity_permission'}:
            yield ('timeline','identity',entity)
    # A session, token, shared rule or artifact can occur under different aliases.
    # Related records are leads about that object, not about its owner.
    if kind in {'detection_spec','detection_source','detection_benchmark','detection_trial'}:
        yield ('reference','detection_rule',data['rule_digest'])
    elif kind in {'service_binding','service_continuity'}:
        yield ('reference','service',data['service_id'])
        yield ('timeline','service',data['service_id'])
    elif kind=='identity_session':
        yield ('reference','session',data['session_id'])
    elif kind=='identity_token':
        yield ('reference','token',data['token_id'])
    elif kind=='asset_exposure':
        yield ('reference','asset',data['asset_id'])
    elif kind=='forensic_artifact' and data['state']=='present' and data['integrity']!='mismatch':
        yield ('reference','artifact_'+data['artifact_kind'],data['artifact_digest'])


def _timeline_pairs(domain, points):
    """Compare individual reported events, never the span between unrelated events."""
    seen=set()
    ordered=sorted(set(points))
    for index,left in enumerate(ordered):
        for right in ordered[index+1:]:
            delta=(right[0]-left[0]).total_seconds()
            if delta>900:
                break
            if any(left[col]==right[col] for col in (1,2,3)):
                continue
            # Repackaging the same two inputs cannot add independent support.
            pair=tuple(sorted((left[3],right[3])))
            if pair in seen:
                continue
            seen.add(pair)
            yield dict(domain=domain,seconds_apart=delta,events=[
                dict(time=iso(at),case_id=case_id,fact_type=kind,source_id=source_id,report_id=report_id)
                for at,case_id,kind,_,source_id,report_id in (left,right)])


def discover_supplied_entity_key_candidates(service,token):
    """Verify cited sources for bounded typed references. Never save identity links."""
    from gabriel.identity.evidence_store import EvidenceError
    from gabriel.identity.model_protocol import decode
    from gabriel.identity.specialist_analysis import validate_document
    from gabriel.identity.cases import timestamp

    max_cases,max_reports,max_keys,max_sources=50,128,32,256
    with connection(service._dsn) as conn:
        p=service._admin(conn,token)
        total_cases=conn.execute("SELECT count(*) AS n FROM gabriel_identity.cases WHERE organization_id=%s AND purpose='investigation'",
            (p.organization_id,)).fetchone()['n']
        case_rows=conn.execute("""SELECT id FROM gabriel_identity.cases WHERE organization_id=%s AND purpose='investigation'
            ORDER BY created_at DESC,id DESC LIMIT %s""",(p.organization_id,max_cases+1)).fetchall()
        case_ids=[str(row['id']) for row in case_rows[:max_cases]]
        truncated=total_cases>max_cases
        rows=[]
        if case_ids:
            rows=conn.execute("""SELECT e.id,e.case_id FROM gabriel_identity.evidence_objects e
                WHERE e.organization_id=%s AND e.case_id::text=ANY(%s) AND e.state='ready'
                ORDER BY e.observed_at DESC,e.id DESC LIMIT %s""",(p.organization_id,case_ids,max_reports+1)).fetchall()
        if len(rows)>max_reports:
            truncated=True
        candidates={}
        bad_keys=set()
        reports_checked=0
        unavailable_artifacts=0
        for row in rows[:max_reports]:
            report_id=str(row['id'])
            case_id=str(row['case_id'])
            try:
                packet=service._evidence(conn,p,report_id)
                raw=service._verify(conn,packet)
            except (EvidenceError,AccessDenied):
                unavailable_artifacts+=1
                continue
            service._custody(conn,p,packet,'accessed')
            reports_checked+=1
            if len(raw)>65536:
                continue
            try:
                document=decode(raw.decode('utf-8'))
                validate_document(document,case_id)
            except (InvalidIdentityInput,ValueError,UnicodeError,RecursionError,TypeError):
                continue
            facts={}
            report_sources={}
            valid=True
            for fact in document['facts']:
                keys=list(_correlation_keys(fact))
                if not keys:
                    continue
                source_id=str(identifier(fact['evidence_id']))
                if source_id==report_id or (source_id in report_sources and report_sources[source_id]!=fact['evidence_digest']):
                    valid=False
                    break
                report_sources[source_id]=fact['evidence_digest']
                for key in keys:
                    item=facts.setdefault(key,dict(sources={},times=[],aliases=set(),kinds=set()))
                    item['sources'][source_id]=fact['evidence_digest']
                    item['times'].append(timestamp(fact['event_time']))
                    if key[0]=='timeline':
                        item.setdefault('points',[]).append((item['times'][-1],case_id,fact['type'],
                            fact['evidence_digest'],source_id,report_id))
                    item['kinds'].add(fact['type'])
                    if fact['entity_id']:
                        item['aliases'].add(fact['entity_id'])
            if not valid or len(report_sources)>8:
                unavailable_artifacts+=1
                continue
            for key,item in facts.items():
                candidate=candidates.setdefault(key,{})
                case_item=candidate.setdefault(case_id,dict(reports=set(),sources={},times=[],aliases=set(),kinds=set()))
                case_item['reports'].add(report_id)
                case_item['aliases'].update(item['aliases'])
                case_item['kinds'].update(item['kinds'])
                for source_id,digest in item['sources'].items():
                    previous=case_item['sources'].get(source_id)
                    if previous is not None and previous!=digest:
                        bad_keys.add(key)
                    case_item['sources'][source_id]=digest
                case_item['times'].extend(item['times'])
                if key[0]=='timeline':
                    case_item.setdefault('points',[]).extend(item['points'])
        candidate_keys=[key for key,cases in candidates.items() if len(cases)>=2 and key not in bad_keys
                        and (key[0]!='timeline' or len(set().union(*(item['kinds'] for item in cases.values())))>=2)]
        candidate_keys.sort()
        if len(candidate_keys)>max_keys:
            candidate_keys=candidate_keys[:max_keys]
            truncated=True
        verified_sources={}
        attempted_sources=set()
        results=[]
        timelines=[]
        timelines_truncated=False
        unavailable_candidates=len(bad_keys)
        for key in candidate_keys:
            cases=candidates[key]
            refs={ref for item in cases.values() for ref in item['sources']}
            if len(attempted_sources|refs)>max_sources:
                unavailable_candidates+=1
                truncated=True
                continue
            attempted_sources.update(refs)
            candidate_valid=True
            for case_id,item in sorted(cases.items()):
                for source_id,expected_digest in sorted(item['sources'].items()):
                    cached=verified_sources.get(source_id)
                    if cached is not None:
                        if cached!=(case_id,expected_digest):
                            candidate_valid=False
                            break
                        continue
                    try:
                        source=service._evidence(conn,p,source_id)
                        if str(source['case_id'])!=case_id or source['digest']!=expected_digest:
                            candidate_valid=False
                            break
                        _audit(conn,'evidence.cross_case_entity_key_source_checked',p,source_id)
                        service._verify(conn,source)
                        service._custody(conn,p,source,'accessed')
                    except (AccessDenied,EvidenceError):
                        candidate_valid=False
                        break
                    verified_sources[source_id]=(case_id,expected_digest)
                if not candidate_valid:
                    break
            if not candidate_valid:
                unavailable_candidates+=1
                continue
            if key[0]=='timeline':
                points=sorted(point for item in cases.values() for point in item['points'])
                if len(points)>256:
                    timelines_truncated=True
                for pair in _timeline_pairs(key[1],points[-256:]):
                    if len(timelines)>=20:
                        timelines_truncated=True
                        break
                    timelines.append(pair)
                continue
            windows=[]
            for case_id,item in sorted(cases.items()):
                windows.append(dict(case_id=case_id,reports=sorted(item['reports']),sources=sorted(item['sources']),
                    first_time=iso(min(item['times'])),last_time=iso(max(item['times']))))
            content={digest for item in cases.values() for digest in item['sources'].values()}
            aliases={alias for item in cases.values() for alias in item['aliases']}
            fact_types=sorted({kind for item in cases.values() for kind in item['kinds']})
            results.append(dict(kind=key[1],basis=key[0],cases=windows,fact_types=fact_types,
                different_reported_aliases=len(aliases)>1,distinct_source_contents=len(content),
                windows_overlap=max(min(item['times']) for item in cases.values()) <=
                    min(max(item['times']) for item in cases.values())))
        bundle_pairs={}
        for candidate in results:
            if candidate['basis']!='entity':
                continue
            windows=sorted(candidate['cases'],key=lambda item:item['case_id'])
            for left_index,left in enumerate(windows):
                for right in windows[left_index+1:]:
                    pair=(left['case_id'],right['case_id'])
                    bundle=bundle_pairs.setdefault(pair,dict(shared_key_count=0,fact_types=set(),cases={}))
                    bundle['shared_key_count']+=1
                    bundle['fact_types'].add(candidate['kind'])
                    for window in (left,right):
                        case_item=bundle['cases'].setdefault(window['case_id'],dict(reports=set(),sources=set()))
                        case_item['reports'].update(window['reports'])
                        case_item['sources'].update(window['sources'])
        bundle_rows=[]
        for pair,bundle in bundle_pairs.items():
            if bundle['shared_key_count']<2:
                continue
            bundle_rows.append(dict(cases=[
                    dict(case_id=case_id,reports=sorted(bundle['cases'][case_id]['reports']),
                        sources=sorted(bundle['cases'][case_id]['sources']))
                    for case_id in pair],
                shared_key_count=bundle['shared_key_count'],fact_types=sorted(bundle['fact_types'])))
        bundle_rows.sort(key=lambda item:(-item['shared_key_count'],tuple(case['case_id'] for case in item['cases'])))
        bundles_truncated=len(bundle_rows)>20
        bundle_rows=bundle_rows[:20]
        _audit(conn,'evidence.cross_case_entity_key_candidates_reviewed',p)
        return dict(state='candidate' if results or timelines else 'none',candidates=results,correlated_bundles=bundle_rows,
            timelines=timelines,timelines_truncated=timelines_truncated,
            bundles_truncated=bundles_truncated,cases_considered=len(case_ids),cases_available=total_cases,reports_checked=reports_checked,
            reports_limit=max_reports,truncated=truncated,unavailable_candidates=unavailable_candidates,
            coverage='bounded_partial',unavailable_artifacts=unavailable_artifacts,
            limitations=['Entity leads use the same key and fact type. Reference leads group matching identifiers only within their stated object type. A different alias remains unverified.',
                'Identical source bytes count once per lead. Separate contents and overlapping time ranges alone do not establish independent evidence.',
                'Repeated keys are unverified leads, not identity, incident, causality or independent corroboration.',
                'Only the most recent bounded cases and ready evidence artifacts are scanned; a missing match is not proof of no relationship.',
                'Every displayed source receipt was checked for current bytes and case binding. No case association is saved and no action is taken.'])
