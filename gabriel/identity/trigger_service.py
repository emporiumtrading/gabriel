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

    def evaluate_case(self, token, case_id, snapshot, observation_id=None):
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
            if observation_id is not None:
                observation_id = identifier(observation_id)
                if conn.execute(
                        '''SELECT 1 FROM gabriel_identity.trigger_starts
                           WHERE organization_id=%s AND observation_id=%s''',
                        (principal.organization_id, observation_id)).fetchone():
                    return dict(starts=[], blocked=None, case_id=str(case['id']), widens_scope=False)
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
                       (organization_id,id,case_id,kind,source,reason,observation_id)
                       VALUES (%s,%s,%s,%s,%s,%s,%s)''',
                    (principal.organization_id, start_id, case['id'], start['kind'], start['source'],
                     start['reason'], observation_id))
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

    def evaluate_changed_capture(self, token, case_id, page_text, lease_id, observation_id):
        """Offer a read-only start after an already approved capture changes."""
        with connection(self.service._dsn) as conn:
            principal = self.service._human(conn, token, write=True)
            case = self.service._case(conn, principal, identifier(case_id), open_only=True)
            lease = conn.execute(
                '''SELECT id, state, intake_enabled, scheduled_review_enabled, expires_at
                   FROM gabriel_identity.browser_leases
                   WHERE organization_id=%s AND case_id=%s AND id=%s''',
                (principal.organization_id, case['id'], identifier(lease_id))).fetchone()
            observation = conn.execute(
                '''SELECT id, lease_id, sequence, content_digest, state
                   FROM gabriel_identity.browser_observations
                   WHERE organization_id=%s AND id=%s''',
                (principal.organization_id, identifier(observation_id))).fetchone()
            previous = None
            if observation:
                previous = conn.execute(
                    '''SELECT content_digest FROM gabriel_identity.browser_observations
                       WHERE organization_id=%s AND lease_id=%s AND state='captured'
                         AND sequence<%s
                       ORDER BY sequence DESC LIMIT 1''',
                    (principal.organization_id, observation['lease_id'], observation['sequence'])).fetchone()
            now = conn.execute('SELECT clock_timestamp() AS t').fetchone()['t']
        if (lease is None or observation is None or str(observation['lease_id']) != str(lease['id'])
                or observation['state'] != 'captured'):
            return dict(starts=[], blocked=None, case_id=str(case['id']), widens_scope=False)
        changed = previous is None or previous['content_digest'] != observation['content_digest']
        snapshot = empty_snapshot(str(case['id']))
        snapshot['changed_captures'] = 1 if changed else 0
        snapshot['page_text'] = page_text if type(page_text) is str else ''
        snapshot['leases'] = [dict(
            id=str(lease['id']),
            active=lease['state'] == 'active' and lease['expires_at'] > now,
            intake_enabled=bool(lease['intake_enabled']),
            scheduled_review_enabled=bool(lease['scheduled_review_enabled']))]
        return self.evaluate_case(token, case_id, snapshot, observation_id=observation['id'])
