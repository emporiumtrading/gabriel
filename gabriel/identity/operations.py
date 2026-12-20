"""Read-only review signals and an audited, count-only organization report."""
from datetime import timedelta
from hashlib import sha256
from uuid import uuid4

from gabriel.identity.attack_pattern_runs import public as verified_run
from gabriel.identity.cases import iso, timestamp
from gabriel.identity.case_workflow import CURRENT_ASSIGNMENT, REMINDER_DUE, REMINDER_MINUTES
from gabriel.identity.evidence_store import canonical
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, _audit, connection


def review_signals(service, token):
    """Derive the inbox from saved runs. A review of another input cannot clear it."""
    with connection(service._dsn) as conn:
        member = service._human(conn, token, content=True)
        return _signals(conn, member)


def _signals(conn, member):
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


def attention_queue(service, token):
    """Escalate unhandled work to on-duty admins when its original clock expires."""
    with connection(service._dsn) as conn:
        # A visible queue must not keep an otherwise idle login alive.
        member = service._principal(conn, token, lock=True, refresh=False)
        if member.role not in {'owner','admin','analyst'}:
            raise AccessDenied('operation_not_permitted')
        admin = member.role in {'owner', 'admin'}
        scope = dict(org=member.organization_id, actor=member.user_id, admin=admin)
        now = conn.execute('SELECT statement_timestamp() AS now').fetchone()['now']
        signals = _signals(conn, member)
        pending = conn.execute(f"""
            WITH latest AS (
              SELECT DISTINCT ON (case_id) * FROM gabriel_identity.case_triage
              WHERE organization_id=%(org)s ORDER BY case_id,revision DESC
            ), reminders AS (
              SELECT c.id AS case_id,c.title,t.priority,t.evidence_id AS item,'triage' AS kind,
                     t.created_at + ({REMINDER_MINUTES}) * interval '1 minute' AS due,
                     false AS unavailable,true AS personal
              FROM latest t JOIN gabriel_identity.cases c ON (c.organization_id,c.id)=(t.organization_id,t.case_id)
              WHERE c.purpose='investigation' AND c.state='open' AND t.priority IN ('urgent','elevated')
                AND (%(admin)s OR %(actor)s=(SELECT assigned_to FROM gabriel_identity.case_assignments a
                      WHERE (a.organization_id,a.case_id)=(c.organization_id,c.id) ORDER BY sequence DESC LIMIT 1))
                AND NOT EXISTS (SELECT 1 FROM gabriel_identity.finding_escalations f
                      WHERE (f.organization_id,f.case_id,f.triage_revision)=(t.organization_id,t.case_id,t.revision))
              UNION ALL
              SELECT c.id,c.title,t.priority,f.id,'handoff',{REMINDER_DUE},
                     NOT (u.active AND m.active AND m.role IN ('owner','admin')),
                     %(actor)s IN (assignment.reviewer_id,f.requester_id)
              FROM gabriel_identity.finding_escalations f
              {CURRENT_ASSIGNMENT}
              JOIN gabriel_identity.cases c ON (c.organization_id,c.id)=(f.organization_id,f.case_id)
              JOIN gabriel_identity.case_triage t
                ON (t.organization_id,t.case_id,t.revision)=(f.organization_id,f.case_id,f.triage_revision)
              JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(f.organization_id,assignment.reviewer_id)
              JOIN gabriel_identity.memberships m ON (m.organization_id,m.user_id)=(u.organization_id,u.id)
              WHERE f.organization_id=%(org)s AND c.purpose='investigation'
                AND (%(admin)s OR f.requester_id=%(actor)s)
                AND NOT EXISTS (SELECT 1 FROM gabriel_identity.finding_escalation_decisions d
                         WHERE (d.organization_id,d.escalation_id)=(f.organization_id,f.id))
            )
            SELECT * FROM reminders
            WHERE unavailable OR due<=%(at)s OR (personal AND (priority IN ('urgent','elevated')
                  OR due<=%(at)s + interval '5 minutes'))
            ORDER BY unavailable DESC, (due<=%(at)s) DESC, due, item LIMIT 51
        """, dict(scope, at=now)).fetchall()

    for signal in signals['rows']:
        if signal['can_triage']:
            pending.append(dict(case_id=signal['case_id'], title=signal['title'], item=signal['run_id'],
                                kind='hunt', priority='urgent review suggested', unavailable=False,
                                due=timestamp(signal['created_at']) + timedelta(minutes=15)))
    alerts = []
    for row in pending:
        due = row['due']
        stage = ('reviewer unavailable' if row['unavailable'] else 'time elapsed' if now>=due
                 else 'due soon' if due-now<=timedelta(minutes=5) else 'review requested')
        alerts.append(dict(case_id=str(row['case_id']), title=row['title'], item=str(row['item']),
                           kind=row['kind'], priority=row['priority'], due=iso(due), stage=stage,
                           escalated=row['unavailable'] or now>=due))
    alerts.sort(key=lambda item: (not item['escalated'], item['due'], item['item']))
    return dict(rows=alerts[:50], truncated=signals['truncated'] or len(alerts)>50,
                unverifiable=signals['unverifiable'], checked_at=iso(now))


def alert_summary(queue):
    rows = queue['rows']
    return dict(count=len(rows), escalated=sum(item['escalated'] for item in rows),
                incomplete=bool(queue['truncated'] or queue['unverifiable']),
                revision=sha256(canonical(rows)).hexdigest())


def organization_report(service, token, days):
    """Use a single PostgreSQL snapshot across counts. Never export raw case fields."""
    if type(days) is not int or days not in (1, 7, 30, 90):
        raise InvalidIdentityInput('invalid_organization_report_window')
    with connection(service._dsn) as conn:
        if isinstance(token, str) and token.startswith('gbr1_'):
            from gabriel.identity.report_grants import authorize_report
            member = authorize_report(conn, token, days)
        else:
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
              (SELECT count(*) FROM gabriel_identity.evidence_exports x
                WHERE x.organization_id=s.org AND x.evidence_id IN (SELECT id FROM activity)
                  AND x.state='prepared') AS pending_exports,
              (SELECT count(*) FROM gabriel_identity.evidence_exports x
                WHERE x.organization_id=s.org AND x.evidence_id IN (SELECT id FROM activity)
                  AND x.state='completed' AND NOT EXISTS (
                      SELECT 1 FROM gabriel_identity.evidence_export_dispositions d
                      WHERE d.organization_id=s.org AND d.export_id=x.id)) AS exports_without_disposition,
              (SELECT count(*) FROM gabriel_identity.purge_attempts a
                WHERE a.organization_id=s.org AND a.evidence_id IN (SELECT id FROM activity)
                  AND a.state='prepared') AS pending_purges,
              (SELECT count(*) FROM gabriel_identity.purge_attempts a
                JOIN gabriel_identity.evidence_objects e ON (a.organization_id,a.evidence_id)=(e.organization_id,e.id)
                WHERE a.organization_id=s.org AND e.case_id IN (SELECT id FROM investigations)
                  AND a.state='prepared' AND EXISTS (
                      SELECT 1 FROM gabriel_identity.legal_holds h
                      WHERE h.organization_id=s.org AND h.case_id=e.case_id AND h.state='active')) AS held_pending_purges,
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


def configuration_snapshot(service, token, as_of=None):
    """Reconstruct recorded policy revisions at an instant without replaying a write."""
    bound = timestamp(as_of)
    with connection(service._dsn) as conn:
        p = service._admin(conn, token)
        # A single statement gives all policy domains the same MVCC snapshot.
        row = conn.execute("""
            WITH boundary AS (SELECT %(org)s::uuid AS org,
                coalesce(%(bound)s::timestamptz,statement_timestamp()) AS cutoff)
            SELECT cutoff, cutoff > statement_timestamp() AS future,
              (SELECT to_jsonb(r) FROM (
                SELECT revision,days,case_days,memory_days,audit_days,backup_days,
                       max(days) OVER () AS historical_floor_days
                FROM gabriel_identity.retention_policies
                WHERE organization_id=b.org AND created_at<=cutoff ORDER BY revision DESC LIMIT 1) r) AS retention,
              (SELECT to_jsonb(r) FROM (
                SELECT revision,approval_ttl,distinct_approver FROM gabriel_identity.action_policies
                WHERE organization_id=b.org AND created_at<=cutoff ORDER BY revision DESC LIMIT 1) r) AS closure,
              (SELECT to_jsonb(r) FROM (
                SELECT revision,max_age_seconds,fingerprint FROM gabriel_identity.checkpoint_policies
                WHERE organization_id=b.org AND created_at<=cutoff ORDER BY revision DESC LIMIT 1) r) AS checkpoint,
              (SELECT to_jsonb(r) FROM (
                SELECT id,enabled,month_microusd,day_microusd,investigation_microusd
                FROM gabriel_identity.model_budget_policies
                WHERE organization_id=b.org AND created_at<=cutoff ORDER BY created_at DESC,id DESC LIMIT 1) r) AS budget
            FROM boundary b
        """, dict(org=p.organization_id,bound=bound)).fetchone()
        if row.pop('future'):
            raise InvalidIdentityInput('future_policy_snapshot')
        cutoff = iso(row.pop('cutoff'))
        version = dict(schema=1, organization_id=str(p.organization_id), policies=row)
        return dict(snapshot=version, as_of=cutoff, sha256=sha256(canonical(version)).hexdigest())


def reconcile_records(service, token):
    """Identify unresolved copy and preservation reviews, without changing any lifecycle state."""
    with connection(service._dsn) as conn:
        p = service._admin(conn, token)
        counts = conn.execute("""
            WITH policy AS (
                SELECT max(days) AS floor_days FROM gabriel_identity.retention_policies
                WHERE organization_id=%(org)s
            ), objects AS (
                SELECT e.id, p.floor_days IS NULL AS unconfigured,
                    e.state='ready' AND e.observed_at<=statement_timestamp()-p.floor_days*interval '24 hours'
                        AS past_floor,
                    EXISTS (SELECT 1 FROM gabriel_identity.legal_holds h
                    WHERE h.organization_id=e.organization_id AND h.case_id=e.case_id AND h.state='active') AS held,
                    EXISTS (SELECT 1 FROM gabriel_identity.purge_attempts a WHERE a.organization_id=e.organization_id
                        AND a.evidence_id=e.id AND a.state='prepared') AS pending,
                    EXISTS (SELECT 1 FROM gabriel_identity.purge_attempts a WHERE a.organization_id=e.organization_id
                        AND a.evidence_id=e.id AND a.state='completed') AS removed
                FROM gabriel_identity.evidence_objects e CROSS JOIN policy p WHERE e.organization_id=%(org)s
            ), copies AS (
                SELECT o.held,o.removed,o.past_floor,x.state,coalesce((SELECT d.disposition
                    FROM gabriel_identity.evidence_export_dispositions d
                    WHERE d.organization_id=x.organization_id AND d.export_id=x.id
                    ORDER BY revision DESC LIMIT 1),'unknown') AS disposition
                FROM gabriel_identity.evidence_exports x JOIN objects o ON o.id=x.evidence_id
                WHERE x.organization_id=%(org)s
            )
            SELECT (SELECT count(*) FROM objects WHERE unconfigured AND NOT removed) AS missing_policy,
                (SELECT count(*) FROM objects WHERE past_floor AND NOT removed AND held) AS past_floor_held,
                (SELECT count(*) FROM objects WHERE past_floor AND NOT removed AND NOT held) AS past_floor_unheld,
                (SELECT count(*) FROM objects WHERE held AND pending) AS held_prepared_purges,
                count(*) FILTER (WHERE past_floor AND NOT removed AND disposition!='reported_disposed')
                    AS outstanding_copies_past_floor,
                count(*) FILTER (WHERE state='prepared') AS pending_exports,
                count(*) FILTER (WHERE state='file_write_failed') AS failed_writes,
                count(*) FILTER (WHERE state IN ('completed','file_write_failed') AND disposition='unknown') AS unresolved_copies,
                count(*) FILTER (WHERE held AND disposition='reported_disposed') AS disposed_reports_on_held_cases,
                count(*) FILTER (WHERE removed AND disposition!='reported_disposed') AS outstanding_after_primary_removal
            FROM copies
        """, dict(org=p.organization_id)).fetchone()
        return dict(counts=counts, review_required=any(counts.values()), deletion_verified=False,
                    scope='organization_all_cases', changes_applied=False)


def main():
    import argparse
    import json
    import os
    from gabriel.identity.cli import read_secret
    from gabriel.identity.service import IdentityError, IdentityService
    parser = argparse.ArgumentParser(description='Read-only organization policy and records checks')
    parser.add_argument('command', choices=('configuration','reconcile-records'))
    parser.add_argument('--token-file', required=True)
    parser.add_argument('--as-of')
    args = parser.parse_args()
    if args.as_of and args.command != 'configuration':
        parser.error('--as-of applies to configuration only')
    try:
        service = IdentityService(read_secret(os.environ['GABRIEL_IDENTITY_DSN_FILE']))
        token = read_secret(args.token_file,128)
        result = (configuration_snapshot(service,token,args.as_of) if args.command=='configuration'
                  else reconcile_records(service,token))
        print(json.dumps(result, sort_keys=True))
    except (IdentityError, ValueError, OSError, KeyError):
        parser.error('organization review unavailable')


if __name__ == '__main__':
    main()
