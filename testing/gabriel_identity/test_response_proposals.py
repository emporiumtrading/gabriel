"""Fast validation tests for the governed, local-only response plan boundary."""
import pytest
from uuid import uuid4

from gabriel.identity.response_proposals import OPERATIONS, ResponseProposalService
from gabriel.identity.service import InvalidIdentityInput


@pytest.fixture

def proposals():
    return object()


def test_operations_map_to_fixed_target_types():
    assert OPERATIONS == {
        'contain_endpoint': 'endpoint',
        'suspend_account': 'account',
        'block_indicator': 'indicator',
        'isolate_cloud_resource': 'cloud_resource',
        'restore_service': 'service',
    }


@pytest.mark.parametrize('operation', ['execute_command', 'delete_evidence', 'deploy_rule', ''])
def test_unknown_or_executing_operations_are_rejected_before_storage(proposals, operation):
    with pytest.raises(InvalidIdentityInput, match='invalid_response_operation'):
        ResponseProposalService.propose(proposals, 'token', str(uuid4()), str(uuid4()), operation=operation,
            target_reference='host-1', rationale='Reason', expected_effect='Expected',
            preconditions=['Ready'], dependencies=['Approval'], rollback='Revert',
            verification='Check', evidence_ids=['evidence'])


@pytest.mark.parametrize('target', ['*', '../host', 'host with spaces', 'host\nother', ''])
def test_target_reference_must_be_exact_and_single_line(proposals, target):
    with pytest.raises(InvalidIdentityInput, match='invalid_response_target'):
        ResponseProposalService.propose(proposals, 'token', str(uuid4()), str(uuid4()), operation='contain_endpoint',
            target_reference=target, rationale='Reason', expected_effect='Expected',
            preconditions=['Ready'], dependencies=['Approval'], rollback='Revert',
            verification='Check', evidence_ids=['evidence'])


def test_proposal_service_exposes_no_action_dispatch_method(proposals):
    assert not {'dispatch', 'approve_and_execute', 'execute_proposal'} & set(ResponseProposalService.__dict__)
