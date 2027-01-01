from testing.gabriel_browser.impact_check import repudiated


def test_signed_effect_with_matching_claims():
    event = "Cancellation requests removed reservations for two at East and four at West."
    proof = "Both offices repudiated all six cancellations. Signed invoices show each affected site incurred charges and all lost access."
    assert repudiated(event, proof)
    assert not repudiated(event, proof.replace("six", "seven"))
    assert not repudiated(event, proof.replace("Signed", "Draft"))
    assert not repudiated(event, proof.replace("repudiated", "never repudiated"))
    assert not repudiated(event, proof.replace("cancellations", "payments"))


def test_independent_loss_is_distinct_from_attribution():
    event = "A process erased the invoices from both stores."
    proof = "Both owners verified missing invoices against bank records and repudiated the deletions."
    assert repudiated(event, proof)
    assert not repudiated(event, proof.replace("invoices", "labels"))
    assert not repudiated(event, proof.replace("repudiated", "approved"))
    assert not repudiated(event, proof.replace("verified", "never verified"))
