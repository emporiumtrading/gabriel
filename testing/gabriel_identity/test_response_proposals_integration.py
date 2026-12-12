"""Database-backed response planning, review, evidence binding and idempotency."""
import secrets
from uuid import uuid4

import pytest

from gabriel.identity.response_proposals import ResponseProposalService
from gabriel.identity.service import AccessDenied
from testing.gabriel_identity.test_cases_integration import case, cases, database, evidence, tenant

pytestmark = pytest.mark.integration


def test_response_plan_is_evidence_bound_and_requires_distinct_human_review(tenant, cases, case, evidence):
    analyst_secret = secrets.token_urlsafe(24)
    analyst_id = tenant.service.create_member(tenant.token, 'proposal_analyst', analyst_secret, 'analyst')
    analyst = tenant.service.login(tenant.org, 'proposal_analyst', analyst_secret)
    service = ResponseProposalService(tenant.db.app, cases.store)
    request_id = str(uuid4())
    fields = dict(operation='contain_endpoint', target_reference='endpoint-7', rationale='Isolate the suspected endpoint',
        expected_effect='Stop suspected lateral movement', preconditions=['Owner confirms current assignment'],
        dependencies=['Endpoint isolation approval'], rollback='Release isolation and confirm connectivity',
        verification='Check endpoint heartbeat and incident timeline', evidence_ids=[evidence['id']])

    submitted = service.propose(analyst.token, case['id'], request_id, **fields)
    assert submitted['state'] == 'draft_submitted'
    assert submitted['execution_state'] == 'not_available_in_this_workflow'
    assert submitted['external_actions_authorized'] is False
    assert submitted['evidence_current'] is True
    replay = service.propose(analyst.token, case['id'], request_id, **fields)
    assert replay['id'] == submitted['id'] and replay['evidence_current'] is True
    with pytest.raises(AccessDenied, match='operation_not_permitted'):
        service.decide(analyst.token, submitted['id'], submitted['digest'], 'accept_for_planning', 'Analyst review')

    decision = service.decide(tenant.token, submitted['id'], submitted['digest'], 'accept_for_planning', 'Plan reviewed')
    assert decision == {'proposal_id': submitted['id'], 'state': 'accepted_for_planning',
                        'external_actions_authorized': False,
                        'execution_state': 'not_available_in_this_workflow'}
    assert service.read(tenant.token, submitted['id'])['decision']['decision'] == 'accept_for_planning'

    requester_secret = secrets.token_urlsafe(24)
    requester_id = tenant.service.create_member(tenant.token, 'proposal_admin_requester', requester_secret, 'admin')
    requester = tenant.service.login(tenant.org, 'proposal_admin_requester', requester_secret)
    self_proposal = service.propose(requester.token, case['id'], str(uuid4()), **fields)
    with pytest.raises(AccessDenied, match='response_proposal_self_review_denied'):
        service.decide(requester.token, self_proposal['id'], self_proposal['digest'],
                       'accept_for_planning', 'Self review')
    assert str(analyst_id) == submitted['requested_by']
    assert str(requester_id) == self_proposal['requested_by']
    assert not {'dispatch', 'approve_and_execute', 'execute_proposal'} & set(ResponseProposalService.__dict__)
