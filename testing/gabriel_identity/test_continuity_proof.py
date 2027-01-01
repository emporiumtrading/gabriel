import pytest
from testing.gabriel_browser import continuity_proof as policy


EVENT = "The message has the same occurrence ID as the scheduled training alarm."
PROOF = "The service logged a redelivery. Both entries refer to the acknowledged training alarm."
ORDER = "In the approved failover a controller ordered staff to disconnect the primary. The reserve was designated."
RECOVERY = "The primary bench lost connectivity within the approved window. The reserve served every request and the primary passed a service test after recovery."


def resolve(monkeypatch, role="alert_triage", observations=None, **overrides):
    monkeypatch.setattr(policy.previous, "resolve", lambda *args: ("abstain", "open_question"))
    args = dict(role=role, rows=observations or [("Operator", EVENT), ("Receiver", PROOF)],
                gaps=[], prediction=("benign", .1), votes=[("benign", 0)]*2,
                finding=("benign", 1), harm=False)
    return policy.resolve(**(args | overrides))[0]


def test_duplicate_needs_verified_underlying_event(monkeypatch):
    assert resolve(monkeypatch) == "benign"
    assert resolve(monkeypatch, observations=[("Receiver", PROOF), ("Operator", EVENT)]) == "benign"
    assert resolve(monkeypatch, observations=[("Operator", EVENT), ("Receiver", "The service logged a redelivery.")]) == "abstain"


@pytest.mark.parametrize("change", [
    {"harm": True}, {"gaps":["Delivery count unavailable"]}, {"finding":("escalate",1)},
    {"observations":[("Receiver", EVENT), ("receiver", PROOF)]},
    {"observations":[("Audit", EVENT), ("Receiver", PROOF + " A different event was concealed.")]},
    {"observations":[("Audit", EVENT), ("Receiver", PROOF + " It was unauthorized.")]},
])
def test_repeated_delivery_preserves_contradiction(monkeypatch, change):
    assert resolve(monkeypatch, **change) == "abstain"


def test_failover_needs_scope_continuity_and_restoration(monkeypatch):
    def check(proof):
        return resolve(monkeypatch, "response_remediation", [("Order", ORDER), ("Monitor", proof)])
    assert check(RECOVERY) == "benign"
    assert check(RECOVERY.replace("primary bench lost", "reserve bench lost")) == "abstain"
    assert check(RECOVERY.replace("served every", "served some")) == "abstain"
    assert check(RECOVERY.replace("after recovery", "before recovery")) == "abstain"
    assert check(RECOVERY + " A separate user lost access.") == "abstain"
