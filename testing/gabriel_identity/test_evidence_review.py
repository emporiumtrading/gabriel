import pytest
from collections import Counter
from testing.gabriel_browser.evidence_training import curriculum, contrasts
from testing.gabriel_browser.evidence_review import delivery_conflict, reconcile_sources, GUIDANCE


def test_balanced_training_and_reserved_boundary():
    assert Counter((r,c) for _,_,r,c in contrasts()) == {
        (r,c):3 for r in GUIDANCE for c in ("benign","gap","attack")}
    assert Counter(i for i,*_ in curriculum()) == {0:105,**{n:39 for n in range(1,31)}}


@pytest.mark.parametrize("first", ["seq=191-200", "queue_depth=10", "Sequence numbers 3 through 12"])
def test_delivery_reconciliation(first):
    for text, conflict in [("All 10 queued records delivered, dropped=0",False),
                           ("Received 9 events",True),("Received 10 events, dropped=1",True)]:
        assert delivery_conflict([("a",first),("b",text)]) is conflict


def check(rows, replies, role="telemetry_health", prior="abstain", label="benign", gaps=()):
    answers = iter(replies)
    return reconcile_sources(lambda *_: next(answers), None, role, "incident_scoping",
                             rows, gaps, prior, [(role,.7),(label,.7)])


@pytest.mark.parametrize("reply", [(0,0),(1,0),(2,1),(3,1),(0,1)])
def test_peer_exceptions(reply):
    rows = [("1","queue_depth=7"),("2","All 7 events acknowledged after planned rotation.")]
    assert check(rows, [(0,1),reply]) == "abstain"


def test_cannot_clear_unbalanced_or_missing_evidence():
    rows = [("1","queue_depth=7"),("2","All 6 events acknowledged.")]
    assert check(rows, [], prior="benign") == "abstain"
    rows[1] = ("2","All 7 events acknowledged.")
    assert check(rows, [], prior="benign",gaps=["Unknown checksum"]) == "abstain"
    assert check(rows, [(0,1),(1,1)]) == "benign"
    assert check(rows, [(0,1),(None,None)]) is None
    assert check(rows, [(0,0)]) == "abstain"


def test_reducing_priority_needs_independent_review():
    rows = [("1","Gap in delivery."),("2","Original counters unavailable.")]
    for answer in (0,1,3):
        assert check(rows, [(2,1),(answer,1)], prior="escalate",label="gap") == "escalate"
    assert check(rows, [(2,1),(2,1)], prior="escalate",label="gap") == "abstain"


def test_practice_disclosures_not_cleared():
    for _,rows,role,label in contrasts():
        if label == "attack":
            assert check(rows, [(0,1),(1,1)], role=role) != "benign"


@pytest.mark.parametrize("role, text", [
    ("dfir_evidence", "Both custodians countersigned the transfer and the hashes agree."),
    ("telemetry_health", "Every record arrived exactly once."),
    ("detection_engineering", "The unique count in the replay stayed below the threshold."),
    ("alert_triage", "The source notice was replayed across three subscriptions."),
])
def test_role_specific_review_requires_both_checks(role, text):
    rows = [("1","Observed anomaly."),("2",text)]
    assert check(rows, [(0,1),(1,1)], role=role) == "benign"
    assert check(rows, [(0,1),(0,1)], role=role) == "abstain"
    rows[1] = ("2", text+" The subject was unrelated.")
    assert check(rows, [], role=role, prior="benign") == "abstain"


@pytest.mark.parametrize("follow", [
    "Signed receipt identifies the object by filename alone.",
    "Verified receipt lists only the display name.",
    "The signed sheet cannot identify the source.",
    "Both signed files match, but the source is ambiguous.",
    "The signed image hashes match.",
])
def test_custody_without_source_is_not_clearable(follow):
    rows = [("a","The probe-20 export references probe-30 on the warrant."), ("b",follow)]
    assert check(rows, [], role="dfir_evidence",prior="benign") == "abstain"


def test_identity_only_evidence_even_without_numeric_sources():
    from testing.gabriel_browser.evidence_review import weak_provenance
    rows = [("a","Export provenance question."),("b","The witness recorded only a filename.")]
    assert weak_provenance(rows)
    rows[1] = ("b","The signed receipt and unique disk serial verify the original digest.")
    assert not weak_provenance(rows)
    assert check(rows, [(0,1),(1,1)], role="dfir_evidence") == "benign"


def test_retired_clearance_is_blocked_despite_two_benign_votes():
    from testing.gabriel_browser.focus_report import DIRECTORY
    from testing.gabriel_browser.blind_series import load
    from testing.gabriel_browser.semantic_review import context_check
    row = load(DIRECTORY/"oak34-pack.json")[0]
    def unexpected(*args):
        pytest.fail("A filename cannot uniquely bind conflicting acquisition sources")
    assert context_check(unexpected, None, "dfir_evidence", "alert_triage",
                          row["observations"], row["gaps"], "benign",
                          [("dfir_evidence", .25), ("benign", .15)],
                          ("benign", "benign")) == "abstain"
