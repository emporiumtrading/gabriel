"""Persist trigger controls and audited automatic starts for one case."""
from uuid import uuid4

from gabriel.identity.service import AccessDenied, _audit, connection, identifier
from gabriel.identity.trigger_engine import TriggerDenied, evaluate


class TriggerService:
    def __init__(self, service):
        self.service = service

    def set_control(self, token, case_id, *, paused=None, stopped=None):
        with connection(self.service._dsn) as conn:
            principal = self.service._human(conn, token, write=True)
            case = self.service._case(conn, principal, identifier(case_id))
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
        result = evaluate(snapshot)
        with connection(self.service._dsn) as conn:
            principal = self.service._human(conn, token, write=True)
            case = self.service._case(conn, principal, identifier(case_id))
            if snapshot['case_id'] != str(case['id']):
                raise AccessDenied('trigger_case_mismatch')
            control = conn.execute(
                '''SELECT paused, stopped, budget_remaining FROM gabriel_identity.trigger_controls
                   WHERE organization_id=%s AND case_id=%s''',
                (principal.organization_id, case['id'])).fetchone()
            if control and (control['paused'] or control['stopped']):
                result = evaluate(dict(snapshot, paused=control['paused'], stopped=control['stopped'],
                                       budget_remaining=control['budget_remaining']))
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
                    '''INSERT INTO gabriel_identity.trigger_controls (organization_id, case_id, budget_remaining)
                       VALUES (%s,%s,%s)
                       ON CONFLICT (organization_id, case_id) DO UPDATE
                       SET budget_remaining=GREATEST(gabriel_identity.trigger_controls.budget_remaining-%s,0),
                           updated_at=clock_timestamp()''',
                    (principal.organization_id, case['id'], max(0, 8 - len(recorded)), len(recorded)))
            return dict(result, starts=recorded, case_id=str(case['id']))
