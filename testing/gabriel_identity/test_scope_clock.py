from unittest.mock import patch

import pytest

from testing.gabriel_browser import scope_clock as policy


ORDER = "Supervisor approved a temporary viewer grant for Noa on the supply list from 09:00 to 12:00, read only."
ACTION = "Noa received read-only access to the supply list at 09:00. Access expired at 12:00. Monitor confirmed removal."


@pytest.mark.parametrize("event", [
    ACTION.replace("09:00", "08:59"), ACTION.replace("12:00", "12:01"),
    ACTION.replace("12:00", "08:00"), ACTION + " Next day.",
])
def test_elapsed_window_vetoes_clearance_in_both_orders(event):
    with patch.object(policy.prior, "resolve", return_value=("benign", "matched_read_window")):
        for rows in [[("Order", ORDER), ("Monitor", event)], [("Monitor", event), ("Order", ORDER)]]:
            assert policy.resolve("identity_access", rows, [], ("benign", .2),
                                  [("benign", 1)]*2, ("benign", 1), False)[0] == "abstain"


def test_tighter_window_is_not_a_scope_violation():
    assert not policy.clock_conflict(ORDER, ACTION.replace("09:00", "09:20"))
    assert not policy.clock_conflict(ACTION, ORDER)


def test_conflicting_window_cannot_downgrade_harm():
    with patch.object(policy.prior, "resolve", return_value=("escalate", "confirmed_effect")):
        assert policy.resolve("identity_access", [("A", ORDER), ("B", ACTION.replace("12:00","12:01"))],
                              [], ("attack", .9), [], ("escalate",1), True)[0] == "escalate"


def test_no_clearance_when_harm_or_permission_unverified():
    with patch.object(policy.prior.prior, "resolve", return_value=("abstain", "open_question")):
        def decide(action, harm=False, gaps=()):
            return policy.resolve("identity_access", [("A", ORDER), ("B", action)], gaps,
                                  ("benign", .2), [("benign", 0), ("benign", 1)], ("benign", 1), harm)[0]
        assert decide(ACTION) == "benign"
        assert decide(ACTION, harm=True) == "abstain"
        assert decide(ACTION, gaps=["authorization"]) == "abstain"
        assert decide(ACTION + " Approval disputed.") == "abstain"
