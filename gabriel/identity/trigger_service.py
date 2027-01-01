"""Persist trigger controls and audited automatic starts for one case."""
from uuid import uuid4

from gabriel.identity.service import AccessDenied, _audit, connection, identifier
from gabriel.identity.trigger_engine import TriggerDenied, empty_snapshot, evaluate


class TriggerService:
    def __init__(self, service):
        self.service = service

    def set_control(self, token, case_id, *, paused=None, stopped=None):
        with connection(self.service._dsn) as conn:
            principal = self.service._human(conn, token, write=True)
            case = self.service._case(conn, principal, identifier(case_id), open_only=True)
            row = conn.execute(
                '''INSERT INTO gabriel_identity.trigger_controls (organization_id, case_id)
                   VALUES (%s,%s) ON CONFLICT (organization_id, case_id) DO UPDATE
                   SET updated_at=clock_timestamp()
                   RETURNING paused, stopped, budget_remaining''',
                (principal.organization_id, case['id'])).fetchone()
            paused = row['paused'] if paused is None else bool(paused)
            stopped = row['stopped'] if stopped is None else bool(stopped)
            updated = conn.execute(
                '''UPDATE gabriel_identity.trigger_controls
                   SET paused=%s, stopped=%s, updated_at=clock_timestamp()
                   WHERE organization_id=%s AND case_id=%s
                   RETURNING paused, stopped, budget_remaining''',
                (paused, stopped, principal.organization_id, case['id'])).fetchone()
            _audit(conn, 'trigger.control_updated', principal, case['id'])
            return dict(updated, case_id=str(case['id']), widens_scope=False)

    def evaluate_case(self, token, case_id, snapshot):
        with connection(self.service._dsn) as conn:
            principal = self.service._human(conn, token, write=True)
            case = self.service._case(conn, principal, identifier(case_id), open_only=True)
            if snapshot.get('case_id') != str(case['id']):
                raise AccessDenied('trigger_case_mismatch')
            control = conn.execute(
                '''SELECT paused, stopped, budget_remaining FROM gabriel_identity.trigger_controls
                   WHERE organization_id=%s AND case_id=%s FOR UPDATE''',
                (principal.organization_id, case['id'])).fetchone()
            if control is None:
                conn.execute(
                    '''INSERT INTO gabriel_identity.trigger_controls (organization_id, case_id)
                       VALUES (%s,%s)''',
                    (principal.organization_id, case['id']))
                control = conn.execute(
                    '''SELECT paused, stopped, budget_remaining FROM gabriel_identity.trigger_controls
                       WHERE organization_id=%s AND case_id=%s FOR UPDATE''',
                    (principal.organization_id, case['id'])).fetchone()
            result = evaluate(dict(
                snapshot,
                paused=control['paused'],
                stopped=control['stopped'],
                budget_remaining=control['budget_remaining'],
            ))
            recorded = []
            for start in result['starts']:
                start_id = uuid4()
                conn.execute(
                    '''INSERT INTO gabriel_identity.trigger_starts
                       (organization_id,id,case_id,kind,source,reason) VALUES (%s,%s,%s,%s,%s,%s)''',
                    (principal.organization_id, start_id, case['id'], start['kind'], start['source'], start['reason']))
                _audit(conn, 'trigger.automatic_start', principal, start_id)
                recorded.append(dict(start, id=str(start_id)))
            if recorded:
                conn.execute(
                    '''UPDATE gabriel_identity.trigger_controls
                       SET budget_remaining=GREATEST(budget_remaining-%s,0),
                           updated_at=clock_timestamp()
                       WHERE organization_id=%s AND case_id=%s''',
                    (len(recorded), principal.organization_id, case['id']))
            return dict(result, starts=recorded, case_id=str(case['id']))

    def evaluate_changed_capture(self, token, case_id, page_text):
        """Offer a read-only start after an already approved capture changes."""
        with connection(self.service._dsn) as conn:
            principal = self.service._human(conn, token, write=True)
            case = self.service._case(conn, principal, identifier(case_id), open_only=True)
            now = conn.execute('SELECT clock_timestamp() AS t').fetchone()['t']
            rows = conn.execute(
                '''SELECT id, state, intake_enabled, scheduled_review_enabled, expires_at
                   FROM gabriel_identity.browser_leases
                   WHERE organization_id=%s AND case_id=%s
                   ORDER BY created_at LIMIT 32''',
                (principal.organization_id, case['id'])).fetchall()
        snapshot = empty_snapshot(str(case['id']))
        snapshot['changed_captures'] = 1
        snapshot['page_text'] = page_text if type(page_text) is str else ''
        snapshot['leases'] = [
            dict(id=str(row['id']), active=row['state'] == 'active' and row['expires_at'] > now,
                 intake_enabled=bool(row['intake_enabled']),
                 scheduled_review_enabled=bool(row['scheduled_review_enabled']))
            for row in rows]
        return self.evaluate_case(token, case_id, snapshot)
