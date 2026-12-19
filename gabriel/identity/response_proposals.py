"""Case-bound response proposals for review and planning only; never execute actions."""
from datetime import timedelta
import re
from uuid import uuid4

from gabriel.identity.cases import CaseService, iso, object_aad
from gabriel.identity.evidence_store import canonical
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, _audit, _digest, connection, identifier
from hashlib import sha256


OPERATIONS = {
    'contain_endpoint': 'endpoint',
    'suspend_account': 'account',
    'block_indicator': 'indicator',
    'isolate_cloud_resource': 'cloud_resource',
    'restore_service': 'service',
}
FIELDS = {'schema_version', 'scope', 'case_id', 'operation', 'target_type', 'target_reference',
          'rationale', 'expected_effect', 'preconditions', 'dependencies', 'rollback', 'verification',
          'evidence', 'ttl', 'external_actions_authorized'}


def digest(value):
    return sha256(canonical(value)).hexdigest()


def _text(value, maximum, code):
    if (type(value) is not str or not 1 <= len(value.strip()) <= maximum
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise InvalidIdentityInput(code)
    try:
        value.encode('utf-8')
    except UnicodeError:
        raise InvalidIdentityInput(code) from None
    return value.strip()


def _list(value, maximum_items, maximum_text, code):
    if type(value) is not list or not 1 <= len(value) <= maximum_items:
        raise InvalidIdentityInput(code)
    values = [_text(item, maximum_text, code) for item in value]
    if len(set(values)) != len(values):
        raise InvalidIdentityInput(code)
    return values


class ResponseProposalService(CaseService):
    def _row(self, conn, p, proposal_id, *, lock=False):
        row = conn.execute('SELECT * FROM gabriel_identity.response_proposals '
            'WHERE organization_id=%s AND id=%s'+(' FOR UPDATE' if lock else ''),
            (p.organization_id, identifier(proposal_id))).fetchone()
        if not row or digest(row['payload']) != row['digest']:
            raise AccessDenied('response_proposal_not_accessible')
        if type(row['payload']) is not dict or set(row['payload']) != FIELDS:
            raise AccessDenied('response_proposal_payload_invalid')
        return row

    def _sources_current(self, conn, p, case, payload):
        for expected in payload['evidence']:
            row = self._evidence(conn, p, identifier(expected['id']))
            if (row['case_id'] != case['id'] or row['state'] != 'ready' or self._disposition(conn, row)
                    or row['digest'] != expected['digest']
                    or sha256(object_aad(row)).hexdigest() != expected['context_digest']):
                return False
            self._verify(conn, row)
            chain = self._chain(conn, row)
            if not chain or chain[-1]['event_hash'] != expected['custody_head']:
                return False
        return True

    def _view(self, conn, p, row):
        case = self._case(conn, p, row['case_id'])
        decision = conn.execute('SELECT reviewer_id,decision,rationale,created_at FROM '
            'gabriel_identity.response_proposal_decisions WHERE organization_id=%s AND proposal_id=%s',
            (p.organization_id, row['id'])).fetchone()
        current = self._sources_current(conn, p, case, row['payload'])
        expired = conn.execute('SELECT clock_timestamp() >= %s AS value', (row['expires_at'],)).fetchone()['value']
        state = 'expired' if expired and row['state'] == 'draft_submitted' else row['state']
        return dict(id=str(row['id']), case_id=str(row['case_id']), request_id=str(row['request_id']),
            requested_by=str(row['requested_by']), payload=row['payload'], digest=row['digest'], state=state,
            evidence_current=current, created_at=iso(row['created_at']), expires_at=iso(row['expires_at']),
            decision=dict(reviewer_id=str(decision['reviewer_id']), decision=decision['decision'],
                rationale=decision['rationale'], created_at=iso(decision['created_at'])) if decision else None,
            execution_state='not_available_in_this_workflow', external_actions_authorized=False)

    def propose(self, token, case_id, request_id, *, operation, target_reference, rationale,
                expected_effect, preconditions, dependencies, rollback, verification, evidence_ids, ttl=1800):
        request_id = identifier(request_id)
        if type(operation) is not str or operation not in OPERATIONS:
            raise InvalidIdentityInput('invalid_response_operation')
        target_type = OPERATIONS[operation]
        target_reference = _text(target_reference, 128, 'invalid_response_target')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}', target_reference):
            raise InvalidIdentityInput('invalid_response_target')
        rationale = _text(rationale, 400, 'invalid_response_rationale')
        expected_effect = _text(expected_effect, 400, 'invalid_response_effect')
        preconditions = _list(preconditions, 8, 256, 'invalid_response_preconditions')
        dependencies = _list(dependencies, 8, 256, 'invalid_response_dependencies')
        rollback = _text(rollback, 400, 'invalid_response_rollback')
        verification = _text(verification, 400, 'invalid_response_verification')
        if (type(evidence_ids) is not list or not 1 <= len(evidence_ids) <= 8
                or type(ttl) is not int or not 60 <= ttl <= 3600):
            raise InvalidIdentityInput('invalid_response_proposal')
        evidence_ids = [identifier(value) for value in evidence_ids]
        if len(set(evidence_ids)) != len(evidence_ids):
            raise InvalidIdentityInput('invalid_response_evidence')

        with connection(self._dsn) as conn:
            p = self._human(conn, token, write=True, content=True)
            if p.role not in {'owner', 'admin', 'analyst'}:
                raise AccessDenied('response_proposal_role_denied')
            case = self._case(conn, p, case_id, open_only=True)
            # Serialize retries before touching evidence custody. A replay must
            # return the original receipt without changing its bound custody head.
            lock_key = str(p.organization_id) + ':' + str(request_id)
            conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', (lock_key,))
            request = conn.execute('SELECT * FROM gabriel_identity.response_proposals '
                'WHERE organization_id=%s AND request_id=%s FOR UPDATE',
                (p.organization_id, request_id)).fetchone()
            if request:
                existing = self._row(conn, p, request['id'])
                payload = existing['payload']
                matches = (request['case_id'] == case['id'] and request['requested_by'] == p.user_id
                    and request['requester_session'] == _digest(token)
                    and payload['case_id'] == str(case['id']) and payload['operation'] == operation
                    and payload['target_type'] == target_type and payload['target_reference'] == target_reference
                    and payload['rationale'] == rationale and payload['expected_effect'] == expected_effect
                    and payload['preconditions'] == preconditions and payload['dependencies'] == dependencies
                    and payload['rollback'] == rollback and payload['verification'] == verification
                    and payload['ttl'] == ttl and [identifier(item['id']) for item in payload['evidence']] == evidence_ids)
                if not matches:
                    raise AccessDenied('response_proposal_request_conflict')
                return self._view(conn, p, existing)
            evidence = []
            for evidence_id in evidence_ids:
                row = self._evidence(conn, p, evidence_id)
                if row['case_id'] != case['id'] or row['state'] != 'ready' or self._disposition(conn, row):
                    raise AccessDenied('response_proposal_evidence_unavailable')
                self._verify(conn, row)
                self._custody(conn, p, row, 'accessed')
                chain = self._chain(conn, row)
                _audit(conn, 'evidence.accessed', p, row['id'])
                evidence.append(dict(id=str(row['id']), digest=row['digest'],
                    context_digest=sha256(object_aad(row)).hexdigest(), custody_head=chain[-1]['event_hash']))
            payload = dict(schema_version=1, scope='gabriel-local-response-planning-only',
                case_id=str(case['id']), operation=operation, target_type=target_type,
                target_reference=target_reference, rationale=rationale, expected_effect=expected_effect,
                preconditions=preconditions, dependencies=dependencies, rollback=rollback,
                verification=verification, evidence=evidence, ttl=ttl, external_actions_authorized=False)
            proposal_digest = digest(payload)
            count = conn.execute('SELECT count(*) AS n FROM gabriel_identity.response_proposals '
                'WHERE organization_id=%s AND case_id=%s', (p.organization_id, case['id'])).fetchone()['n']
            if count >= 64:
                raise AccessDenied('response_proposal_limit')
            now = conn.execute('SELECT clock_timestamp() AS t').fetchone()['t']
            row = conn.execute('''INSERT INTO gabriel_identity.response_proposals
                (organization_id,id,request_id,case_id,requested_by,requester_session,payload,digest,state,created_at,expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s,'draft_submitted',%s,%s) RETURNING *''',
                (p.organization_id, uuid4(), request_id, case['id'], p.user_id, _digest(token),
                 canonical(payload).decode(), proposal_digest, now, now + timedelta(seconds=ttl))).fetchone()
            _audit(conn, 'response_proposal.submitted', p, row['id'])
            return self._view(conn, p, row)

    def list_for_case(self, token, case_id):
        with connection(self._dsn) as conn:
            p = self._human(conn, token)
            case = self._case(conn, p, case_id)
            rows = conn.execute('SELECT * FROM gabriel_identity.response_proposals '
                'WHERE organization_id=%s AND case_id=%s ORDER BY created_at DESC,id DESC LIMIT 65',
                (p.organization_id, case['id'])).fetchall()
            if len(rows) > 64:
                raise AccessDenied('response_proposal_limit')
            if p.role not in {'owner', 'admin'}:
                rows = [row for row in rows if row['requested_by'] == p.user_id]
            return [self._view(conn, p, self._row(conn, p, row['id'])) for row in rows]

    def read(self, token, proposal_id):
        with connection(self._dsn) as conn:
            p = self._human(conn, token)
            row = self._row(conn, p, proposal_id)
            if p.role not in {'owner', 'admin'} and row['requested_by'] != p.user_id:
                raise AccessDenied('response_proposal_not_accessible')
            return self._view(conn, p, row)

    def decide(self, token, proposal_id, expected_digest, decision, rationale):
        if decision not in {'accept_for_planning', 'decline'} or not re.fullmatch('[a-f0-9]{64}', str(expected_digest)):
            raise InvalidIdentityInput('invalid_response_proposal_decision')
        rationale = _text(rationale, 400, 'invalid_response_decision_rationale')
        with connection(self._dsn) as conn:
            p = self._admin(conn, token)
            row = self._row(conn, p, proposal_id, lock=True)
            if row['digest'] != expected_digest or row['state'] != 'draft_submitted':
                raise AccessDenied('response_proposal_changed')
            if row['requested_by'] == p.user_id:
                raise AccessDenied('response_proposal_self_review_denied')
            case = self._case(conn, p, row['case_id'], open_only=True)
            now = conn.execute('SELECT clock_timestamp() AS t').fetchone()['t']
            if row['expires_at'] <= now:
                raise AccessDenied('response_proposal_expired')
            if not self._sources_current(conn, p, case, row['payload']):
                raise AccessDenied('response_proposal_evidence_changed')
            state = 'accepted_for_planning' if decision == 'accept_for_planning' else 'declined'
            conn.execute('''INSERT INTO gabriel_identity.response_proposal_decisions
                (organization_id,id,proposal_id,reviewer_id,reviewer_session,proposal_digest,decision,rationale)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',
                (p.organization_id, uuid4(), row['id'], p.user_id, _digest(token), row['digest'], decision, rationale))
            conn.execute('UPDATE gabriel_identity.response_proposals SET state=%s '
                'WHERE organization_id=%s AND id=%s', (state, p.organization_id, row['id']))
            _audit(conn, 'response_proposal.'+decision, p, row['id'])
            return dict(proposal_id=str(row['id']), state=state,
                external_actions_authorized=False, execution_state='not_available_in_this_workflow')
