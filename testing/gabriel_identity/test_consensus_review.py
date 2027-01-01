"""Exercise independent second-review checks with the prior outcome held fixed."""
import pytest
from testing.gabriel_browser import consensus_review as review


@pytest.fixture
def abstain(monkeypatch):
    monkeypatch.setattr(review.context_trial, "resolve", lambda *args: ("abstain", "prior"))


@pytest.mark.parametrize("role, event, proof", [
    ("identity_access", "Time-limited credentials were issued.",
     "IT approved the exact account and permission. It expired at the agreed deadline."),
    ("recovery_learning", "An approved image was restored.",
     "All hashes matched and functional tests passed."),
    ("response_remediation", "Staff paused a secondary node.",
     "An approved drill specified all actions on the standby and the cluster remained intact."),
])
def test_scope_and_contradictions(abstain, role, event, proof):
    def decide(text, gaps=(), second="benign"):
        return review.resolve(role, [("Signal", event), ("Audit", text)], gaps, ("benign", 0.2),
                              [("benign", 1), (second, 1)], ("benign", 1), False)[0]
    assert decide(proof) == "benign"
    assert decide(proof, gaps=["Missing approval"]) == "abstain"
    assert decide(proof, second="escalate") == "abstain"
    for extra in (" Approval pending.", " An intruder remained.", " Scope exceeded."):
        assert decide(proof + extra) == "abstain"


def test_unexercised_boundary_blocks_consensus(monkeypatch):
    monkeypatch.setattr(review.context_trial, "resolve", lambda *args: ("benign", "prior"))
    rows = [("Rule", "Rate control"), ("QA", "The boundary was never tested.")]
    assert review.resolve("detection_engineering", rows, [], ("benign", 1),
                          [("benign", 1)]*2, ("benign", 1), False)[0] == "abstain"


def test_verified_harm_needs_actual_evidence(abstain):
    def decide(proof):
        rows = [("Runtime", "A process modified appointment times."), ("Review", proof)]
        return review.resolve("malware_memory_exploit", rows, [], ("benign", 1),
                              [("escalate", 1)]*2, ("escalate", 1), False)[0]
    assert decide("Analysts confirmed malware.") == "escalate"
    assert decide("Analysts found no confirmed malware.") == "abstain"
    assert decide("A simulation confirmed malware.") == "abstain"
