"""Fresh synthetic tables. Only explicitly bound claims can be compared."""
import json
from uuid import uuid4

import pytest

from gabriel.identity import browser_comparisons, device_review
from gabriel.identity.investigation_report import build
from gabriel.identity.local_investigation import LocalRoom
from test_device_review import navigation
from test_local_investigation import record


def coverage(source, state, host="box-22"):
    return f"\t\tHost\tLog source\tCoverage\n\t{host}\t{source}\t{state}"


def approval(state, incident="change-227", host="box-22", kind="Privilege grant"):
    return f"\t\tHost\tIncident ID\tIdentity event\tAuthorized\n\t{host}\t{incident}\t{kind}\t{state}"


def artifact(digest, custody):
    return (
        "\t\tEvent time\tEntity ID\tArtifact kind\tArtifact digest\tState\tIntegrity\tCustody\tRecord count\tClock state\tAuthorized\n"
        f"\t2026-01-01T01:00:00Z\tunit-61\tMemory dump\t{digest}\tPresent\tMatch\t{custody}\t2\tVerified\tYes"
    )


def test_review_of_a_return_can_find_an_earlier_scoped_comparison(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    earlier = record(room, 1, coverage("Edge", "Available"))
    trigger = record(room, 2, "Benign detection trial: expected miss, observed match")
    request = room.reviews.pending["detection_engineering"][0]
    device_review.publish(request.with_suffix(".advice"), 1)
    room.record(room.case, **navigation(3, "dashboard", links=["monitoring"]))
    result = navigation(3, "monitoring", coverage("Edge", "Missing"))
    room.record(room.case, **result)
    (job,) = tmp_path.glob("*.challenge")
    device_review.publish(job.with_suffix(".advice"), 0)

    def read():
        return room.read(room.case, [s["evidence"] for s in room.samples])[
            "device_reviews"
        ]

    data = read()
    (question,) = data["challenges"]
    assert question["evidence"] == [trigger, result["evidence"]]
    (comparison,) = data["comparisons"]
    assert comparison["state"] == "disputed"
    assert comparison["evidence"] == [earlier, result["evidence"]]
    assert not any(q.get("challenge") for q in data["followups"])
    record(room, 1, coverage("Other", "Available"))
    assert read()["comparisons"][0]["state"] == "unresolved"
    room.close()


@pytest.mark.parametrize(
    "other",
    [
        approval("Yes"),
        approval("No", host="box-33"),
        approval("No", incident="c-99"),
        approval("No", kind="MFA disabled"),
        approval("No", incident="unknown"),
    ],
)
def test_no_join_on_duplicate_or_partial_identifier(other):
    room = LocalRoom(uuid4())
    record(room, 1, approval("Yes"))
    record(room, 2, other)
    assert not room.report["comparisons"]


def test_matching_change_conflict_survives_approval_and_preserves_privacy():
    room = LocalRoom(uuid4())
    ids = [record(room, i, approval(state)) for i, state in enumerate(["Yes", "No"])]
    (result,) = room.report["comparisons"]
    assert result["state"] == "disputed" and result["evidence"] == ids
    text = build(room.run_id, room.samples, room.report, 2)
    assert "Approval reports disagree" in text and "Prompt review" in text
    for secret in ["box-22", "change-227"]:
        assert secret not in text + json.dumps(room.report)


def test_custody_requires_same_artifact_and_explicit_reports():
    digest = uuid4().hex + uuid4().hex
    room = LocalRoom(uuid4())
    first = record(room, 1, artifact(digest, "Complete"))
    record(room, 2, artifact(uuid4().hex + uuid4().hex, "Gap"))
    assert not room.report["comparisons"]
    last = record(room, 3, artifact(digest, "Gap"))
    (result,) = room.report["comparisons"]
    assert result["owner"] == "dfir_evidence" and result["state"] == "disputed"
    assert result["evidence"] == [first, last]
    assert digest not in json.dumps(room.report)


def test_ambiguous_or_already_cited_context_cannot_extend_a_question():
    question = dict(recipient="identity_access", evidence=["a", "b"])
    samples = [dict(tab=k, evidence=k) for k in "abc"]
    comparison = dict(
        variants=[["b"], ["c"]],
        owner="identity_access",
        state="lead",
        summary="Example",
        evidence=["b", "c"],
    )
    for matches in (
        [],
        [comparison, comparison],
        [dict(comparison, evidence=["a", "b"], variants=[["a"], ["b"]])],
        [dict(comparison, variants=[["a", "c"], ["b"]])],
    ):
        assert (
            browser_comparisons.assess([question], matches, samples)[0]["state"]
            == "unresolved"
        )
    assert (
        browser_comparisons.assess([question], [comparison], samples, omitted=1)[0][
            "state"
        ]
        == "unresolved"
    )


def test_cited_but_unrelated_view_keeps_another_source_eligible(monkeypatch, tmp_path):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    record(room, 1, "Benign detection trial: expected miss, observed match")
    request = room.reviews.pending["detection_engineering"][0]
    device_review.publish(request.with_suffix(".advice"), 1)
    room.record(room.case, **navigation(2, "dashboard", links=["monitoring"]))
    origin = navigation(2, "monitoring", coverage("Edge", "Missing"))
    room.record(room.case, **origin)
    (job,) = tmp_path.glob("*.challenge")
    device_review.publish(job.with_suffix(".advice"), 0)
    room.record(room.case, **navigation(3, "dashboard", links=["health"]))
    room.record(room.case, **navigation(3, "health", coverage("Billing", "Available")))
    assert any(q.get("challenge") and q.get("checks") for q in room.followups.values())
    room.record(room.case, **navigation(4, "dashboard", links=["monitoring", "alerts"]))
    (url,) = room.pending_routes(4)
    assert url.endswith("/monitoring")
    room.authorize(4, url)
    other = navigation(4, "monitoring", coverage("Edge", "Available"))
    room.record(room.case, **other)
    data = room.read(room.case, [s["evidence"] for s in room.samples])["device_reviews"]
    (answer,) = data["comparisons"]
    assert answer["state"] == "disputed"
    assert answer["evidence"] == [origin["evidence"], other["evidence"]]
    room.close()


def test_same_tab_and_mirrors_do_not_supply_missing_corroboration():
    room = LocalRoom(uuid4())
    first = record(room, 1, coverage("Login", "Missing"))
    record(room, 1, coverage("Login", "Available"), page="audit")
    assert not room.report["comparisons"]
    record(room, 2, coverage("Login", "Missing"))
    question = dict(recipient="telemetry_health", evidence=[first])
    (result,) = browser_comparisons.assess(
        [question], room.report["comparisons"], room.samples
    )
    assert result["state"] == "unresolved"
    assert "same-tab" in result["summary"]
