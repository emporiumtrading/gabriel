import pytest

from testing.gabriel_browser.interval_boundary import grant_matches, interval, fixture_matches


ORDER = "The manager authorized operator Rey to isolate only the valley host from 08:20 to 09:00 with backup verified."
RECORD = "Rey isolated only the valley host at 08:21 and reconnected at 08:55. Backup confirmed throughout."


def test_bound_clock_and_actor():
    assert interval(ORDER, RECORD)


@pytest.mark.parametrize("changed", [
    RECORD.replace("08:21", "08:19"), RECORD.replace("08:55", "09:10"),
    RECORD.replace("08:55", "08:20"), RECORD.replace("Rey", "Hal"),
    RECORD.replace("valley", "hill"), RECORD + " Next day.",
])
def test_reject_mismatched_window(changed):
    assert not interval(ORDER, changed)


def test_expected_duration_and_scope():
    event = "Temporary list reader access for the summer team from 08:00 to 11:00."
    proof = "May read only the summer list for a three-hour interval."
    assert grant_matches(event, proof)
    assert not grant_matches(event, proof.replace("summer", "winter"))
    assert not grant_matches(event, proof.replace("three", "one"))


def test_test_counts_must_reconcile():
    observed = "Matched all 7 simulations and skipped all 8 valid requests."
    spec = "Approved 15 before testing. Only 7 should match."
    assert fixture_matches(observed, spec)
    assert not fixture_matches(observed, spec.replace("15", "14"))
    assert not fixture_matches(observed, spec.replace("7", "8"))


def test_read_window():
    from testing.gabriel_browser.grant_window import corroborates
    order = "Director approved a temporary viewer grant for Kai on the draft register from 14:00 to 15:00, read only."
    audit = "Kai received read-only access to the draft register at 14:00. Access expired at 15:00. Monitor confirmed removal."
    assert corroborates(order, audit)
    for old, new in (("Kai", "Amy"), ("draft", "staff"), ("15:00", "15:02"),
                     ("read-only", "editor"), ("confirmed", "never confirmed")):
        assert not corroborates(order, audit.replace(old,new))
