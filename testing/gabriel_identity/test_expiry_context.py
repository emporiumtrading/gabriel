import pytest
from testing.gabriel_browser.expiry_context import verified_interval


ORDER = "The temporary account was approved for the laboratory shift."
PROOF = "The operator used the assigned factor for the scheduled read. The session closed before the entitlement expired."


def test_expiry_of_entitlement_is_separate_from_missing_evidence():
    clarified = verified_interval("identity_access", ORDER, PROOF)
    assert clarified and clarified[0] == ORDER
    assert "within the authorized interval" in clarified[1]


@pytest.mark.parametrize("old,new", [
    ("before","after"), ("assigned factor","shared factor"),
    ("scheduled read","unapproved write"), ("closed", "might have closed"),
    ("entitlement expired","records expired"),
])
def test_uncertain_or_different_event_stays_open(old,new):
    assert verified_interval("identity_access",ORDER,PROOF.replace(old,new)) is None


def test_advisory_corroboration_requires_current_ownership():
    old = "The indicator listed a former tenant and expired before the current connection."
    current = "The authority verified the current lease and matched the scheduled feed."
    assert verified_interval("threat_intelligence", old, current)
    assert verified_interval("threat_intelligence", old, current.replace("current","former")) is None
