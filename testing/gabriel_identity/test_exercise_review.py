import pytest

from testing.gabriel_browser.exercise_review import resolve

EVENT = "One room disconnected while adjacent offices stayed online."
PLAN = "An approved isolation drill covered these hosts and the same window."
CHECK = "Supervisors confirmed reconnection after the drill ended."


def decision(proof, gaps=(), witness=("benign", 1)):
    return resolve("response_remediation", [("Monitor", EVENT), ("Owner", proof)], gaps,
                   ("benign", .5), [("benign", 1), witness], ("benign", 1), False)


def test_scoped_and_verified():
    assert decision(PLAN+" "+CHECK)[0] == "benign"


@pytest.mark.parametrize("proof", [PLAN, CHECK, PLAN.replace("same window", "next window")+" "+CHECK,
                                   PLAN+" "+CHECK+" Other hosts remained offline.",
                                   PLAN+" "+CHECK.replace("confirmed", "never confirmed")])
def test_incomplete_or_contradictory(proof):
    assert decision(proof)[0] != "benign"


def test_no_override_for_uncertainty():
    assert decision(PLAN+" "+CHECK, ["Missing owner"])[0] != "benign"
    assert decision(PLAN+" "+CHECK, witness=("abstain", 1))[0] != "benign"
