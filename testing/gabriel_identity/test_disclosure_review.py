"""Local classroom checks never confer live escalation authority."""
import pytest

from testing.gabriel_browser import incident_classroom as classroom

SENT = "Records show a service forwarded protected invoices to an outside recipient."
DENIAL = "The records custodian denied approving that disclosure."


@pytest.mark.parametrize(
    "first,second",
    [
        ("A relay blocked delivery.", SENT + " " + DENIAL),
        ("Suspected transfer only.", SENT + " " + DENIAL),
        ("A supervisor approved the release.", SENT + " " + DENIAL),
        ("A test message was proposed.", SENT + " " + DENIAL),
        (
            "Review started.",
            SENT + " The records custodian denied approving another transfer.",
        ),
        ("Review started.", SENT + " The custodian denied approving the deletion."),
        (SENT, DENIAL),
        (
            "Review started.",
            SENT.replace("forwarded", "might have forwarded") + " " + DENIAL,
        ),
        (
            "Review started.",
            SENT.replace("forwarded", "never forwarded") + " " + DENIAL,
        ),
    ],
)
def test_no_cross_record_or_uncertain_promotions(monkeypatch, first, second):
    monkeypatch.setattr(
        classroom, "infer", lambda *args: pytest.fail("Not eligible for confirmation")
    )
    assert not classroom.review_disclosure(None, [("a", first), ("b", second)], [])


@pytest.mark.parametrize(
    "vote,ref,expected",
    [(0, 1, True), (0, 0, False), (1, 1, False), (None, None, False)],
)
def test_require_matching_citation(monkeypatch, vote, ref, expected):
    monkeypatch.setattr(classroom, "infer", lambda *args: (vote, ref))
    records = [("a", "Relay inventory received."), ("b", SENT + " " + DENIAL)]
    assert classroom.review_disclosure(None, records, []) is expected
    assert not classroom.review_disclosure(None, records, ["delivery status unknown"])
