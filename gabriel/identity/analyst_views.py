"""Bounded tenant metadata for analyst source health and audit screens."""
from gabriel.identity.browser_sessions import BrowserSessionService
from gabriel.identity.cases import iso
from gabriel.identity.service import AccessDenied,InvalidIdentityInput,connection,identifier
from datetime import datetime,timezone


def audit_history(service,token,*,after=None,search=''):
    if (type(search) is not str or len(search.strip())>80
            or any(ord(char)<32 or ord(char)==127 for char in search)):
        raise InvalidIdentityInput('invalid_audit_search')
    search=search.strip()
    with connection(service._dsn) as conn:
        p=service._human(conn,token)
        if p.role=='viewer': raise AccessDenied('audit_role_required')
        clauses=['organization_id=%s']
        params=[p.organization_id]
        if search:
            clauses.append('(strpos(lower(event),lower(%s))>0 OR strpos(lower(coalesce(actor_id::text,\'\')),lower(%s))>0 OR strpos(lower(coalesce(target_id::text,\'\')),lower(%s))>0)')
            params.extend((search,search,search))
        if after is not None:
            cursor=conn.execute('SELECT id,created_at FROM gabriel_identity.audit_events WHERE organization_id=%s AND id=%s',
                (p.organization_id,identifier(after))).fetchone()
            if not cursor: raise AccessDenied('audit_cursor_not_accessible')
            clauses.append('(created_at,id)<(%s,%s)')
            params.extend((cursor['created_at'],cursor['id']))
        rows=conn.execute('''SELECT id,event,actor_id,target_id,created_at FROM gabriel_identity.audit_events WHERE '''
            +' AND '.join(clauses)+' ORDER BY created_at DESC,id DESC LIMIT 51',params).fetchall()
        events=[dict(id=str(row['id']),event=row['event'],actor_id=str(row['actor_id']) if row['actor_id'] else None,
            target_id=str(row['target_id']) if row['target_id'] else None,created_at=iso(row['created_at'])) for row in rows[:50]]
        return dict(events=events,next_after=events[-1]['id'] if len(rows)>50 else None,
            truncated=len(rows)>50,limit=50,search=search)


def report_history(service,token,case_id,*,after=None,search=''):
    """Page metadata-only report-generation audit events for a case.

    Reports are regenerated from current case metadata when downloaded; this history
    records accesses, not immutable copies of past report contents.
    """
    if (type(search) is not str or len(search.strip())>80
            or any(ord(char)<32 or ord(char)==127 for char in search)):
        raise InvalidIdentityInput('invalid_report_search')
    search=search.strip()
    with connection(service._dsn) as conn:
        p=service._human(conn,token)
        if p.role=='viewer':
            raise AccessDenied('report_history_role_required')
        case=service._case(conn,p,case_id)
        clauses=['organization_id=%s','event=%s','target_id=%s']
        params=[p.organization_id,'case.report_generated',case['id']]
        if search:
            clauses.append('strpos(lower(coalesce(actor_id::text,\'\')),lower(%s))>0')
            params.append(search)
        if after is not None:
            cursor=conn.execute('''SELECT id,created_at FROM gabriel_identity.audit_events
                WHERE organization_id=%s AND event=%s AND target_id=%s AND id=%s''',
                (p.organization_id,'case.report_generated',case['id'],identifier(after))).fetchone()
            if not cursor:
                raise AccessDenied('report_cursor_not_accessible')
            clauses.append('(created_at,id)<(%s,%s)')
            params.extend((cursor['created_at'],cursor['id']))
        rows=conn.execute('''SELECT id,actor_id,created_at FROM gabriel_identity.audit_events WHERE '''
            +' AND '.join(clauses)+' ORDER BY created_at DESC,id DESC LIMIT 21',params).fetchall()
    entries=[dict(id=str(row['id']),actor_id=str(row['actor_id']) if row['actor_id'] else None,
        created_at=iso(row['created_at']),kind='case report generated') for row in rows[:20]]
    return dict(entries=entries,next_after=entries[-1]['id'] if len(rows)>20 else None,
        truncated=len(rows)>20,limit=20,search=search)


def source_health(service,token,case_id=None):
    with connection(service._dsn) as conn:
        p=service._human(conn,token)
        if case_id is None:
            rows=conn.execute('''SELECT id FROM gabriel_identity.browser_leases
                WHERE organization_id=%s ORDER BY created_at DESC,id DESC LIMIT 33''',(p.organization_id,)).fetchall()
        else:
            case=service._case(conn,p,case_id)
            rows=conn.execute('''SELECT id FROM gabriel_identity.browser_leases
                WHERE organization_id=%s AND case_id=%s ORDER BY created_at DESC,id DESC LIMIT 33''',(p.organization_id,case['id'])).fetchall()
    browser=BrowserSessionService(service._dsn,service.store)
    sources=[]
    # Reuse authoritative live task/session/role checks; each sample has its own transaction.
    for row in rows[:32]:
        lease=browser.get_browser_lease(token,row['id'])
        health=('disconnected' if lease['state']=='disconnected' else 'authority_unavailable' if not lease['authorization_current']
            else 'awaiting_connection' if lease['state']=='pending' else 'recent_heartbeat' if lease['heartbeat_fresh'] else 'coverage_gap')
        with connection(service._dsn) as conn:
            capture=conn.execute('''SELECT count(*) AS n,max(r.created_at) AS last_capture FROM gabriel_identity.browser_observations o
                JOIN gabriel_identity.browser_observation_receipts r ON (r.organization_id,r.observation_id)=(o.organization_id,o.id)
                WHERE o.organization_id=%s AND o.lease_id=%s AND o.state='captured' ''',(lease['organization_id'],lease['id'])).fetchone()
        sources.append(dict(captured_observations=capture['n'],last_capture=iso(capture['last_capture']),
            scheduled_permission=lease['scheduled_review_enabled'],id=str(lease['id']),case_id=str(lease['case_id']),browser=lease['browser'],health=health,
            state=lease['state'],expires_at=iso(lease['expires_at']),last_seen=iso(lease['last_seen']),
            authorization_current=lease['authorization_current'],heartbeat_fresh=lease['heartbeat_fresh'],page_visibility='unverified',
            sampled_at=iso(datetime.now(timezone.utc))))
    return dict(sources=sources,truncated=len(rows)>32,limit=32,sampling='individual_live_checks',coverage='partial')


def last_case_capture(service,token,case_id):
    """Return only the newest durable receipt and its case-local evidence reference."""
    with connection(service._dsn) as conn:
        p=service._human(conn,token)
        if p.role=='viewer':
            raise AccessDenied('browser_capture_role_required')
        case=service._case(conn,p,case_id)
        row=conn.execute("""SELECT r.created_at,r.evidence_id,r.mode
            FROM gabriel_identity.browser_leases l
            JOIN gabriel_identity.browser_observations o
              ON (o.organization_id,o.lease_id)=(l.organization_id,l.id)
            JOIN gabriel_identity.browser_observation_receipts r
              ON (r.organization_id,r.observation_id,r.evidence_id)=(o.organization_id,o.id,o.evidence_id)
            JOIN gabriel_identity.evidence_objects e
              ON (e.organization_id,e.case_id,e.id)=(l.organization_id,l.case_id,r.evidence_id)
            WHERE l.organization_id=%s AND l.case_id=%s AND o.state='captured'
            ORDER BY r.created_at DESC,r.observation_id DESC LIMIT 1
            """,(p.organization_id,case['id'])).fetchone()
    return None if row is None else dict(created_at=iso(row['created_at']),evidence_id=str(row['evidence_id']),mode=row['mode'])


CAPTURE_FRESHNESS_SECONDS = 15 * 60


def capture_freshness(capture_at,checked_at):
    if capture_at is None:
        return 'No capture recorded'
    age = (checked_at-capture_at).total_seconds()
    if age < 0:
        return 'Time unavailable: clock mismatch'
    return 'Stale saved capture' if age>=CAPTURE_FRESHNESS_SECONDS else 'Recent saved capture'


def operations_overview(service,token,case_id=None):
    """Snapshot of saved case and run metadata, not a live detector or risk score."""
    scope=identifier(case_id) if case_id is not None else None
    with connection(service._dsn) as conn:
        p=service._human(conn,token,content=True)
        rows=conn.execute("""
            SELECT c.id,c.title,c.state,c.purpose,a.assigned_to,
              CASE WHEN m.active AND u.active AND m.role IN ('owner','admin','analyst')
                THEN u.username END AS active_owner,
              run.id AS run_id,run.state AS run_state,run.updated_at AS run_time,
              capture.last_capture,triage.priority,triage.exposure,triage.confidence,
              GREATEST(c.created_at,a.created_at,run.updated_at,capture.last_capture,triage.created_at) AS tracked_at,
              statement_timestamp() AS sampled_at
            FROM gabriel_identity.cases c
            LEFT JOIN LATERAL (
              SELECT assigned_to,created_at FROM gabriel_identity.case_assignments
              WHERE organization_id=c.organization_id AND case_id=c.id
              ORDER BY sequence DESC LIMIT 1
            ) a ON true
            LEFT JOIN gabriel_identity.memberships m
              ON (m.organization_id,m.user_id)=(c.organization_id,a.assigned_to)
            LEFT JOIN gabriel_identity.users u
              ON (u.organization_id,u.id)=(c.organization_id,a.assigned_to)
            LEFT JOIN LATERAL (
              SELECT cr.id,h.state,h.updated_at FROM gabriel_identity.coordinator_runs cr
              JOIN gabriel_identity.hermes_runs h
                ON (h.organization_id,h.run_id)=(cr.organization_id,cr.id)
              WHERE cr.organization_id=c.organization_id AND cr.case_id=c.id
              ORDER BY cr.created_at DESC,cr.id LIMIT 1
            ) run ON true
            LEFT JOIN LATERAL (
              SELECT max(r.created_at) AS last_capture FROM gabriel_identity.browser_leases l
              JOIN gabriel_identity.browser_observations o
                ON (o.organization_id,o.lease_id)=(l.organization_id,l.id)
              JOIN gabriel_identity.browser_observation_receipts r
                ON (r.organization_id,r.observation_id)=(o.organization_id,o.id)
              WHERE l.organization_id=c.organization_id AND l.case_id=c.id AND o.state='captured'
            ) capture ON true
            LEFT JOIN LATERAL (
              SELECT priority,exposure,confidence,created_at FROM gabriel_identity.case_triage
              WHERE organization_id=c.organization_id AND case_id=c.id
              ORDER BY revision DESC LIMIT 1
            ) triage ON true
            WHERE c.organization_id=%s AND ((%s::uuid IS NULL AND c.state='open') OR c.id=%s::uuid)
            ORDER BY CASE triage.priority WHEN 'urgent' THEN 0 WHEN 'elevated' THEN 1
                WHEN 'routine' THEN 2 ELSE 3 END,tracked_at DESC,c.id LIMIT 101
            """,(p.organization_id,scope,scope)).fetchall()
        checked_at=rows[0]['sampled_at'] if rows else conn.execute('SELECT statement_timestamp() AS t').fetchone()['t']
    cases=[]
    for row in rows[:100]:
        state=row['run_state']
        stale_run=(state in {'queued','planning','delegating','reporting'} and
                   (checked_at-row['run_time']).total_seconds()>180)
        cases.append(dict(id=str(row['id']),title=row['title'],state=row['state'],purpose=row['purpose'],
            owner=row['active_owner'] or ('Assigned member unavailable' if row['assigned_to'] else 'Unassigned'),
            run_id=str(row['run_id']) if row['run_id'] else None,
            run_state='Needs review: stale run update' if stale_run else
                state.replace('_',' ').title() if state else 'No run recorded',
            priority=row['priority'],exposure=row['exposure'],confidence=row['confidence'],
            tracked_at=iso(row['tracked_at']),last_capture=iso(row['last_capture']),
            freshness=capture_freshness(row['last_capture'],checked_at)))
    return dict(cases=cases,checked_at=iso(checked_at),truncated=len(rows)>100)
