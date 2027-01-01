from itertools import product

from gabriel.identity.permission_review import disposition, REVIEW
from tooling.scripts import gabriel_device_review as reviewer


def test_all_possible_scope_comparisons():
    for execution, authority, finding in product(range(4), repeat=3):
        decision = disposition(execution, authority, finding)
        if (execution, authority, finding) == (0, 1, 0):
            assert decision == "attack"
        elif (execution, authority, finding) in ((0, 0, 1), (1, 1, 1)):
            assert decision == "benign"
        else:
            assert decision == "gap"


def test_workbench_permission_review_roles():
    assert {role for role, guidance in reviewer.NORMAL_REVIEW.items() if REVIEW in guidance} == {
        "alert_triage", "identity_access", "incident_scoping", "response_remediation"
    }
