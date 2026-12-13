"""Read-only review signals and an audited, count-only organization report."""
from hashlib import sha256
from uuid import uuid4

from gabriel.identity.attack_pattern_runs import public as verified_run
from gabriel.identity.cases import iso
from gabriel.identity.evidence_store import canonical
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, _audit, connection


def review_signals(service, token):
    """Derive the inbox from saved runs. A review of another input cannot clear it."""
    with connection(service._dsn) as conn:
        member = service._human(conn, token, content=True)
        rows = conn.execute("""
            SELECT r.*, c.title, e.state AS input_state, e.digest AS stored_digest,
              EXISTS (SELECT 1 FROM gabriel_identity.purge_attempts a
                      WHERE (a.organization_id,a.evidence_id)=(e.organization_id,e.id)
                        AND a.state IN ('prepared','completed')) AS unavailable,
              (SELECT assigned_to FROM gabriel_identity.case_assignments a
               WHERE (a.organization_id,a.case_id)=(c.organization_id,c.id)
               ORDER BY sequence DESC LIMIT 1) AS assigned_to
            FROM gabriel_identity.attack_pattern_runs r
            JOIN gabriel_identity.cases c
              ON (c.organization_id,c.id)=(r.organization_id,r.case_id)
            JOIN gabriel_identity.evidence_objects e
              ON (e.organization_id,e.case_id,e.id)=(r.organization_id,r.case_id,r.input_evidence_id)
            WHERE r.organization_id=%s AND c.state='open' AND c.purpose='investigation'
              AND r.result->'findings' IS DISTINCT FROM '[]'::jsonb
              AND NOT EXISTS (
                SELECT 1 FROM gabriel_identity.case_triage t
                WHERE (t.organization_id,t.case_id,t.evidence_id)=(r.organization_id,r.case_id,r.input_evidence_id)
                AND t.created_at>=r.created_at)
            ORDER BY r.created_at,r.id LIMIT 51
        """, (member.organization_id,)).fetchall()
        signals = []
        unverifiable = 0
        for row in rows[:50]:
            try:
                run = verified_run(row)
                if (row['unavailable'] or row['input_state'] != 'ready' or run['packet']['input_digest'] != row['stored_digest']
                        or not run['result']['findings']):
                    unverifiable += 1
                    continue
            except (AccessDenied, InvalidIdentityInput, KeyError, TypeError, ValueError, OverflowError):
                unverifiable += 1
                continue
            signals.append(dict(case_id=run['case_id'], title=row['title'], run_id=run['id'],
                                can_triage=member.role in {'owner','admin'} or row['assigned_to']==member.user_id,
                                input_id=run['packet']['input_evidence_id'], created_at=run['created_at'],
                                findings=len(run['result']['findings']), as_of=run['packet']['as_of']))
    return dict(rows=signals, truncated=len(rows)>50, unverifiable=unverifiable)


def organization_report(service, token, days):
    """Use a single PostgreSQL snapshot across counts. Never export raw case fields."""
    if type(days) is not int or days not in (1, 7, 30, 90):
        raise InvalidIdentityInput('invalid_organization_report_window')
    with connection(service._dsn) as conn:
        member = service._admin(conn, token)
        counts = conn.execute("""
            WITH scope AS (
              SELECT %s::uuid AS org, statement_timestamp() AS at_time,
                     statement_timestamp() - %s::integer * interval '24 hours' AS since
            ), investigations AS (
              SELECT c.id, c.state, c.created_at FROM gabriel_identity.cases c, scope s
              WHERE c.organization_id=s.org AND c.purpose='investigation'
            ), activity AS (
              SELECT e.id,e.byte_length,e.observed_at,
                     CASE WHEN EXISTS (SELECT 1 FROM gabriel_identity.purge_attempts a
                                      WHERE (a.organization_id,a.evidence_id)=(e.organization_id,e.id)
                                      AND a.state IN ('prepared','completed'))
                          THEN 'unavailable' ELSE e.state END AS state
              FROM gabriel_identity.evidence_objects e, scope s
              WHERE e.organization_id=s.org AND e.case_id IN (SELECT id FROM investigations)
            ), last_triage AS (
              SELECT DISTINCT ON (t.case_id) t.case_id,t.priority,t.exposure,t.confidence
              FROM gabriel_identity.case_triage t, scope s
              WHERE t.organization_id=s.org
              ORDER BY t.case_id,t.revision DESC
            )
            SELECT s.at_time, s.since,
              (SELECT count(*) FROM investigations WHERE created_at BETWEEN s.since AND s.at_time) AS opened,
              (SELECT count(*) FROM activity WHERE observed_at BETWEEN s.since AND s.at_time) AS evidence_registered,
              (SELECT count(*) FROM gabriel_identity.evidence_exports x
                 WHERE x.organization_id=s.org AND x.evidence_id IN (SELECT id FROM activity)
                   AND x.created_at BETWEEN s.since AND s.at_time AND x.state='completed') AS completed_exports,
              (SELECT count(*) FROM gabriel_identity.attack_pattern_runs r
                 WHERE r.organization_id=s.org AND r.case_id IN (SELECT id FROM investigations)
                   AND r.created_at BETWEEN s.since AND s.at_time) AS local_reviews,
              (SELECT count(*) FROM activity WHERE state='ready') AS ready_objects,
              (SELECT COALESCE(sum(byte_length),0) FROM activity WHERE state='ready') AS ready_bytes,
              (SELECT count(*) FROM gabriel_identity.model_evaluation_followups f
                 WHERE f.organization_id=s.org AND f.status='pending'
                   AND f.case_id IN (SELECT id FROM investigations)) AS pending_model_reviews,
              (SELECT count(*) FROM gabriel_identity.legal_holds h
                 WHERE h.organization_id=s.org AND h.state='active'
                   AND h.case_id IN (SELECT id FROM investigations)) AS active_holds,
              (SELECT days FROM gabriel_identity.retention_policies
                 WHERE organization_id=s.org ORDER BY revision DESC LIMIT 1) AS configured_retention_days,
              (SELECT max(days) FROM gabriel_identity.retention_policies
                 WHERE organization_id=s.org) AS historical_policy_floor_days,
              (SELECT jsonb_build_object(
                  'open',count(*),'unassessed',count(*) FILTER (WHERE t.case_id IS NULL),
                  'urgent_priority',count(*) FILTER (WHERE t.priority='urgent'),
                  'broad_exposure',count(*) FILTER (WHERE t.exposure='broad'),
                  'high_confidence',count(*) FILTER (WHERE t.confidence='high'))
                FROM investigations c LEFT JOIN last_triage t ON t.case_id=c.id
                WHERE c.state='open') AS open_cases
            FROM scope s
        """, (member.organization_id, days)).fetchone()
        receipt = uuid4()
        window = {k: counts.pop(k) for k in ('opened','evidence_registered','completed_exports','local_reviews')}
        report = dict(version=1, receipt_id=str(receipt), scope='organization_investigations_only',
                      generated_at=iso(counts.pop('at_time')), since=iso(counts.pop('since')),
                      days=days, period=window, current=counts, compliance='not_assessed',
                      external_copy_deletion_verified=False, source_coverage_verified=False,
                      omitted=['performance cases', 'names and identities', 'raw evidence', 'model answers',
                               'external copies and backup contents'])
        _audit(conn, 'organization.report_generated', member, receipt)
        return dict(report=report, sha256=sha256(canonical(report)).hexdigest())
