import pytest
from unittest.mock import patch

from testing.gabriel_browser import read_grant as checks


PERMIT = "The curator approved temporary viewer access for Jae to read the label book from noon to 16:00."
AUDIT = "Jae was granted read-only access to the label book at 12:05. Access expired at 16:00. The subsequent attempt was blocked."


def test_read_grant():
    assert checks.corroborated(PERMIT, AUDIT)
    assert checks.corroborated(PERMIT, AUDIT.replace("the label book", "that book only"))
    assert not checks.corroborated(PERMIT.replace("curator", "curator never"), AUDIT)


@pytest.mark.parametrize("old,new", [
    ("Jae", "Jan"), ("label", "recipe"), ("12:05", "11:59"), ("16:00", "16:01"),
    ("16:00", "11:30"), ("blocked", "accepted"), ("read-only", "edit"),
    ("blocked.", "blocked. A later request succeeded."), ("blocked", "not blocked"),
])
def test_wrong_grant_is_not_verified(old, new):
    assert not checks.corroborated(PERMIT, AUDIT.replace(old, new))


def test_corroboration_requires_separate_sources_both_orders():
    a, b = ("Ticket", PERMIT), ("Directory", AUDIT)
    with patch.object(checks.previous, "resolve", return_value=("abstain", "open_question")):
        def outcome(rows, gaps=(), harm=False, peer="benign"):
            return checks.resolve("identity_access", rows, gaps, ("benign", 1),
                                  [("benign", 0), (peer, 1)], ("benign", 0), harm)[0]
        assert outcome([a,b]) == outcome([b,a]) == "benign"
        assert outcome([a,b], harm=True) == "abstain"
        assert outcome([a,b], peer="escalate") == "abstain"
        assert outcome([a,b], gaps=["scope"]) == "abstain"
        assert outcome([a,("Ticket", AUDIT)]) == "abstain"
