"""Tenant-scoped human routing for deterministic offline model-evaluation follow-ups."""
import re
from uuid import uuid4

from psycopg.types.json import Jsonb

from gabriel.identity.case_workflow import text as analyst_text
from gabriel.identity.model_evaluation import VERSION, digest
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, _audit, connection, identifier

ROLES = {'owner', 'admin', 'analyst'}
REVIEWER_ROLES = {'owner', 'admin'}
HASH = re.compile(r'[a-f0-9]{64}\\Z')
EVALUATION_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\\Z')
MAX_PENDING_PER_ORGANIZATION = 500
MAX_ASSIGNMENT_REVISIONS = 128
REASONS = {
    'critical_result_missing', 'result_missing', 'decision_outside_expected_set',
    'critical_case_not_escalated', 'required_visibility_gap_unreported',
    'investigation_budget_exceeded', 'independent_review_missing',
    'reviewer_disagreement_or_inadequate_evidence',
}
ITEM_FIELDS = {
    'case_id', 'priority', 'reasons', 'run_sha256', 'review_sha256',
    'corpus_sha256', 'configuration_sha256', 'runs_sha256', 'reviews_sha256',
    'follow_up_id',
}


def _item(value):
    if type(value) is not dict or set(value) != ITEM_FIELDS:
        raise InvalidIdentityInput('invalid_evaluation_follow_up')
    case_id = value['case_id']
    if type(case_id) is not str or not EVALUATION_ID.fullmatch(case_id):
        raise InvalidIdentityInput('invalid_evaluation_case_reference')
    if type(value['priority']) is not str or value['priority'] not in {'urgent', 'review_required'}:
        raise InvalidIdentityInput('invalid_evaluation_follow_up_priority')
    reasons = value['reasons']
    if (type(reasons) is not list or not 1 <= len(reasons) <= 16
            or any(type(reason) is not str or reason not in REASONS for reason in reasons)
            or len(set(reasons)) != len(reasons)):
        raise InvalidIdentityInput('invalid_evaluation_follow_up_reasons')
    for name in ('corpus_sha256', 'configuration_sha256', 'runs_sha256',
                 'reviews_sha256', 'follow_up_id'):
        if type(value[name]) is not str or not HASH.fullmatch(value[name]):
            raise InvalidIdentityInput('invalid_evaluation_follow_up_digest')
    for name in ('run_sha256', 'review_sha256'):
        if value[name] is not None and (type(value[name]) is not str or not HASH.fullmatch(value[name])):
            raise InvalidIdentityInput('invalid_evaluation_case_digest')
    expected = digest({'version': VERSION, **{key: value[key] for key in ITEM_FIELDS - {'follow_up_id'}}})
    if expected != value['follow_up_id']:
        raise AccessDenied('evaluation_follow_up_digest_mismatch')
    return dict(value, reasons=sorted(reasons))


def eligible_reviewers(service, token, case_id):
    with connection(service._dsn) as conn:
        principal = service._human(conn, token, content=True)
        service._case(conn, principal, case_id, open_only=True)
        return conn.execute("""SELECT u.id,u.username
            FROM gabriel_identity.memberships m
            JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
            WHERE m.organization_id=%s AND m.active AND u.active
              AND m.role IN ('owner','admin') AND m.user_id<>%s
            ORDER BY u.username LIMIT 50""", (principal.organization_id, principal.user_id)).fetchall()


def import_follow_up(service, token, case_id, value, reviewer_id, mapping_rationale):
    item = _item(value)
    reviewer_id = identifier(reviewer_id)
    mapping_rationale = analyst_text(mapping_rationale, 1024)
    with connection(service._dsn) as conn:
        principal = service._human(conn, token, write=True, content=True)
        if principal.role not in ROLES:
            raise AccessDenied('evaluation_follow_up_import_not_permitted')
        case = service._case(conn, principal, case_id, open_only=True)
        reviewer = conn.execute("""SELECT 1 FROM gabriel_identity.memberships m
            JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
            WHERE m.organization_id=%s AND m.user_id=%s AND m.active AND u.active
              AND m.role IN ('owner','admin')""",
            (principal.organization_id, reviewer_id)).fetchone()
        if not reviewer or reviewer_id == principal.user_id:
            raise AccessDenied('independent_evaluation_reviewer_required')
        lock_key = 'gabriel-evaluation-follow-ups:' + str(principal.organization_id)
        conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,57193721))', (lock_key,))
        prior = conn.execute("""SELECT id,case_id,evaluator_case_id,priority,reasons,status,
                corpus_sha256,configuration_sha256,runs_sha256,reviews_sha256,
                run_sha256,review_sha256,mapped_by,reviewer_id,mapping_rationale
            FROM gabriel_identity.model_evaluation_followups
            WHERE organization_id=%s AND follow_up_id=%s""",
            (principal.organization_id, item['follow_up_id'])).fetchone()
        expected = (
            case['id'], item['case_id'], item['priority'], item['reasons'],
            item['corpus_sha256'], item['configuration_sha256'], item['runs_sha256'],
            item['reviews_sha256'], item['run_sha256'], item['review_sha256'],
            principal.user_id, reviewer_id, mapping_rationale)
        if prior:
            actual = tuple(prior[key] for key in (
                'case_id','evaluator_case_id','priority','reasons','corpus_sha256',
                'configuration_sha256','runs_sha256','reviews_sha256','run_sha256',
                'review_sha256','mapped_by','mapping_rationale'))
            original_assignment = conn.execute("""SELECT reviewer_id FROM gabriel_identity.model_evaluation_followup_assignments
                WHERE organization_id=%s AND follow_up_id=%s AND revision=1""",
                (principal.organization_id,prior['id'])).fetchone()
            expected_without_reviewer = expected[:-2] + (expected[-1],)
            if (actual != expected_without_reviewer or not original_assignment
                    or original_assignment['reviewer_id'] != reviewer_id):
                raise AccessDenied('evaluation_follow_up_import_conflict')
            return dict(id=str(prior['id']), status=prior['status'], duplicate=True)
        pending = conn.execute("""SELECT count(*) AS n
            FROM gabriel_identity.model_evaluation_followups
            WHERE organization_id=%s AND status='pending'""",
            (principal.organization_id,)).fetchone()['n']
        if pending >= MAX_PENDING_PER_ORGANIZATION:
            raise AccessDenied('evaluation_follow_up_queue_capacity')
        item_id = uuid4()
        _audit(conn, 'model_evaluation.follow_up_imported', principal, item_id)
        conn.execute("""INSERT INTO gabriel_identity.model_evaluation_followups
            (organization_id,id,case_id,follow_up_id,evaluator_case_id,priority,reasons,
             corpus_sha256,configuration_sha256,runs_sha256,reviews_sha256,
             run_sha256,review_sha256,mapped_by,mapping_rationale,reviewer_id)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (principal.organization_id,item_id,case['id'],item['follow_up_id'],item['case_id'],
             item['priority'],Jsonb(item['reasons']),item['corpus_sha256'],
             item['configuration_sha256'],item['runs_sha256'],item['reviews_sha256'],
             item['run_sha256'],item['review_sha256'],principal.user_id,
             mapping_rationale,reviewer_id))
        assignment_id, assignment_request = uuid4(), uuid4()
        assignment_rationale = 'Initial independent review assignment at import.'
        assignment_digest = digest(dict(item_id=str(item_id), reviewer_id=str(reviewer_id),
                                        assigned_by=str(principal.user_id), rationale=assignment_rationale))
        conn.execute("""INSERT INTO gabriel_identity.model_evaluation_followup_assignments
            (organization_id,id,follow_up_id,revision,reviewer_id,assigned_by,request_id,request_digest,rationale)
            VALUES (%s,%s,%s,1,%s,%s,%s,%s,%s)""",
            (principal.organization_id,assignment_id,item_id,reviewer_id,principal.user_id,
             assignment_request,assignment_digest,assignment_rationale))
        return dict(id=str(item_id), status='pending', duplicate=False)


def queue(service, token, *, limit=100):
    if type(limit) is not int or not 1 <= limit <= 100:
        raise InvalidIdentityInput('invalid_evaluation_follow_up_limit')
    with connection(service._dsn) as conn:
        principal = service._human(conn, token, content=True)
        if principal.role == 'viewer':
            raise AccessDenied('evaluation_follow_up_queue_role_required')
        rows = conn.execute("""SELECT q.id,q.case_id,c.title,q.follow_up_id,q.evaluator_case_id,
                q.priority,q.reasons,q.corpus_sha256,q.configuration_sha256,q.runs_sha256,
                q.reviews_sha256,q.run_sha256,q.review_sha256,q.mapping_rationale,
                q.mapped_by,mapper.username AS mapped_by_name,q.reviewer_id,assignment.revision AS assignment_revision,
                reviewer.username AS reviewer_name,(reviewer_membership.active AND reviewer.active) AS reviewer_available,q.status,q.revision,q.decision_rationale,
                decider.username AS decided_by_name,q.created_at,q.decided_at,
                (q.reviewer_id=%s) AS assigned_to_me
            FROM gabriel_identity.model_evaluation_followups q
            JOIN gabriel_identity.cases c ON (c.organization_id,c.id)=(q.organization_id,q.case_id)
            JOIN gabriel_identity.users mapper ON (mapper.organization_id,mapper.id)=(q.organization_id,q.mapped_by)
            JOIN gabriel_identity.users reviewer ON (reviewer.organization_id,reviewer.id)=(q.organization_id,q.reviewer_id)
            JOIN gabriel_identity.memberships reviewer_membership ON (reviewer_membership.organization_id,reviewer_membership.user_id)=(q.organization_id,q.reviewer_id)
            LEFT JOIN LATERAL (
                SELECT revision FROM gabriel_identity.model_evaluation_followup_assignments
                WHERE organization_id=q.organization_id AND follow_up_id=q.id
                ORDER BY revision DESC LIMIT 1
            ) assignment ON true
            LEFT JOIN gabriel_identity.users decider ON (decider.organization_id,decider.id)=(q.organization_id,q.decided_by)
            WHERE q.organization_id=%s AND (%s IN ('owner','admin') OR q.reviewer_id=%s OR q.mapped_by=%s)
            ORDER BY CASE q.status WHEN 'pending' THEN 0 ELSE 1 END,
                CASE q.priority WHEN 'urgent' THEN 0 ELSE 1 END,q.created_at DESC,q.id DESC
            LIMIT %s""",
            (principal.user_id,principal.organization_id,principal.role,
             principal.user_id,principal.user_id,limit+1)).fetchall()
        truncated = len(rows) > limit
        rows = rows[:limit]
        return dict(rows=rows, truncated=truncated)



def reassign(service, token, item_id, expected_revision, reviewer_id, rationale, request_id):
    item_id, reviewer_id, request_id = identifier(item_id), identifier(reviewer_id), identifier(request_id)
    if type(expected_revision) is not int or not 1 <= expected_revision < MAX_ASSIGNMENT_REVISIONS:
        raise InvalidIdentityInput('invalid_evaluation_follow_up_assignment_revision')
    rationale = analyst_text(rationale, 1024)
    with connection(service._dsn) as conn:
        principal = service._human(conn, token, write=True, content=True)
        if principal.role not in REVIEWER_ROLES:
            raise AccessDenied('evaluation_follow_up_reassignment_not_permitted')
        row = conn.execute("""SELECT * FROM gabriel_identity.model_evaluation_followups
            WHERE organization_id=%s AND id=%s FOR UPDATE""",
            (principal.organization_id,item_id)).fetchone()
        if not row or row['status'] != 'pending':
            raise AccessDenied('evaluation_follow_up_not_pending')
        request_digest = digest(dict(item_id=str(item_id), reviewer_id=str(reviewer_id),
                                     rationale=rationale, expected_revision=expected_revision))
        prior = conn.execute("""SELECT revision,request_digest
            FROM gabriel_identity.model_evaluation_followup_assignments
            WHERE organization_id=%s AND follow_up_id=%s AND request_id=%s""",
            (principal.organization_id,item_id,request_id)).fetchone()
        if prior:
            if prior['request_digest'] != request_digest:
                raise AccessDenied('evaluation_follow_up_assignment_conflict')
            return dict(id=str(item_id), revision=prior['revision'], duplicate=True)
        current = conn.execute("""SELECT revision,reviewer_id
            FROM gabriel_identity.model_evaluation_followup_assignments
            WHERE organization_id=%s AND follow_up_id=%s ORDER BY revision DESC LIMIT 1""",
            (principal.organization_id,item_id)).fetchone()
        if not current or current['revision'] != expected_revision or current['reviewer_id'] != row['reviewer_id']:
            raise AccessDenied('evaluation_follow_up_assignment_stale')
        if reviewer_id in {row['mapped_by'],row['reviewer_id']}:
            raise InvalidIdentityInput('evaluation_follow_up_reviewer_unchanged')
        reviewer = conn.execute("""SELECT 1 FROM gabriel_identity.memberships m
            JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
            WHERE m.organization_id=%s AND m.user_id=%s AND m.active AND u.active
              AND m.role IN ('owner','admin')""",
            (principal.organization_id,reviewer_id)).fetchone()
        if not reviewer:
            raise AccessDenied('evaluation_follow_up_reviewer_not_eligible')
        revision = current['revision'] + 1
        _audit(conn,'model_evaluation.follow_up_reassigned',principal,item_id)
        conn.execute("""INSERT INTO gabriel_identity.model_evaluation_followup_assignments
            (organization_id,id,follow_up_id,revision,reviewer_id,assigned_by,request_id,request_digest,rationale)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (principal.organization_id,uuid4(),item_id,revision,reviewer_id,principal.user_id,
             request_id,request_digest,rationale))
        conn.execute("""UPDATE gabriel_identity.model_evaluation_followups
            SET reviewer_id=%s WHERE organization_id=%s AND id=%s AND status='pending'""",
            (reviewer_id,principal.organization_id,item_id))
        return dict(id=str(item_id), revision=revision, duplicate=False)

def decide(service, token, item_id, expected_revision, decision, rationale, request_id):
    item_id, request_id = identifier(item_id), identifier(request_id)
    if type(expected_revision) is not int or expected_revision != 1:
        raise InvalidIdentityInput('invalid_evaluation_follow_up_revision')
    if type(decision) is not str or decision not in {'reviewed','dismissed'}:
        raise InvalidIdentityInput('invalid_evaluation_follow_up_decision')
    rationale = analyst_text(rationale, 1024)
    with connection(service._dsn) as conn:
        principal = service._human(conn, token, write=True, content=True)
        row = conn.execute("""SELECT * FROM gabriel_identity.model_evaluation_followups
            WHERE organization_id=%s AND id=%s FOR UPDATE""",
            (principal.organization_id,item_id)).fetchone()
        if not row or row['reviewer_id'] != principal.user_id or principal.role not in REVIEWER_ROLES:
            raise AccessDenied('evaluation_follow_up_reviewer_required')
        request_digest = digest(dict(item_id=str(item_id), decision=decision,
                                     rationale=rationale, expected_revision=expected_revision))
        if row['status'] != 'pending':
            if row['decision_request_id'] == request_id:
                if row['decision_digest'] != request_digest:
                    raise AccessDenied('evaluation_follow_up_request_conflict')
                return dict(id=str(item_id), status=row['status'], revision=row['revision'], duplicate=True)
            raise AccessDenied('evaluation_follow_up_already_decided')
        if row['revision'] != expected_revision:
            raise AccessDenied('evaluation_follow_up_stale')
        _audit(conn, 'model_evaluation.follow_up_reviewed', principal, item_id)
        conn.execute("""UPDATE gabriel_identity.model_evaluation_followups
            SET status=%s,revision=2,decision_request_id=%s,decision_digest=%s,
                decision_rationale=%s,decided_by=%s,decided_at=clock_timestamp()
            WHERE organization_id=%s AND id=%s AND status='pending' AND revision=%s""",
            (decision,request_id,request_digest,rationale,principal.user_id,
             principal.organization_id,item_id,expected_revision))
        return dict(id=str(item_id), status=decision, revision=2, duplicate=False)
