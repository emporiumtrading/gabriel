from unittest.mock import patch

import pytest

from testing.gabriel_browser import isolation_boundary as policy


def evaluate(event, proof, *, harm=False, gaps=(), source="Change authority", peer="benign"):
    with patch.object(policy.access_boundary, "resolve", return_value=("abstain", "open_question")):
        return policy.resolve("response_remediation", [("Monitor", event), (source, proof)], gaps,
                              ("benign", .2), [("benign", 1), (peer, 1)], ("abstain", 1), harm)[0]


EVENT = "An operator isolated the summit host for ten minutes. All other hosts remained online."
AUTH = "I authorized that operator to isolate only the summit host during those ten minutes and verified uninterrupted service."


def test_independent_scope_and_duration():
    assert evaluate(EVENT, AUTH) == "benign"
    assert evaluate(EVENT, AUTH, harm=True) == "abstain"
    assert evaluate(EVENT, AUTH, gaps=["session"]) == "abstain"
    assert evaluate(EVENT, AUTH, source="monitor") == "abstain"
    assert evaluate(EVENT, AUTH, peer="escalate") == "abstain"


@pytest.mark.parametrize("proof", [
    AUTH.replace("summit", "lake"), AUTH.replace("ten", "five"),
    AUTH.replace("host", "device"), AUTH.replace("verified", "never verified"),
    AUTH + " Additional loss reported.", AUTH.replace("authorized", "denied"),
])
def test_scope_contradictions(proof):
    assert evaluate(EVENT, proof) == "abstain"


def test_alias_is_not_a_missing_sensor():
    team = ("telemetry_health", "incident_scoping")
    with patch.object(policy.access_boundary, "route", return_value=team):
        assert policy.route(team, None, [("Map", "Two affected devices have the same alias."),
                                         ("Registry", "Identifier missing.")]) == team[::-1]
        assert policy.route(team, None, [("Map", "Two missing readings."),
                                         ("Registry", "Identifier missing.")]) == team
