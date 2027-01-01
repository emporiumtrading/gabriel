from itertools import product
from testing.gabriel_browser.enforcement_transfer import reconcile


def test_only_a_claim_of_successful_prevention_can_be_vetoed():
    for decision, execution, state in product(("benign", "attack", "gap"), range(4), range(4)):
        row = {"decision": decision, "votes": [(execution, 0)]}
        observed = reconcile(row, state)
        assert observed == ("gap" if decision == "benign" and execution == 1 and state != 1 else decision)
