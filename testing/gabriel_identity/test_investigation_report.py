"""Run report must separate scope, concerns and uncertainty with local citations."""
from uuid import uuid4

import pytest
from gabriel.identity.investigation_report import build
from gabriel.identity.local_investigation import LocalRoom
from test_browser_sequences import row
from test_local_investigation import record


def render(room):
    return build(room.run_id, room.samples, room.report, len(room.samples))


def test_new_interleaved_case_scope_is_local_and_withdrawn_on_conflict():
    room = LocalRoom(uuid4())
    first, second = uuid4().hex, uuid4().hex
    for i, data in enumerate(
        [
            row("Network", 9, first, outcome="Blocked"),
            row("Process", 4, second, host="other-55"),
            row("Logon", 1, first),
            row("File", 6, second, host="other-55"),
        ],
        1,
    ):
        record(room, i, data)
    report = render(room)
    assert "Host 1, Account 1" in report and "Host 2, Account 1" in report
    assert report.index("authentication (observed) [3]") < report.index(
        "network (blocked) [1]"
    )
    assert "cannot establish a transfer" in report
    assert not any(
        x in report for x in (first, second, "other-55", "desk-44", "staff-08")
    )
    assert all(s["evidence"] in report for s in room.samples)
    assert all(
        "scope" not in group for group in room.report["incident_brief"]["sequences"]
    )
    record(room, 5, row("Network", 9, first, outcome="Succeeded"))
    revised = render(room)
    assert "Ordering withheld" in revised and "Reconcile sources" in revised
    assert "network (blocked)" not in revised and "network (success)" not in revised
    assert "file (observed) [4]" in revised


def test_critical_alert_and_restore_failure_get_distinct_sources():
    room = LocalRoom(uuid4())
    record(room, 1, "Critical alert open")
    record(room, 2, "Restore check failed")
    report = render(room)
    summary = report.split("Reported observations")[0]
    assert "Prompt review" in summary
    assert "compromise is unestablished. [1]" in summary
    assert "before accepting recovery. [2]" in summary
    assert "Alternative to check" in summary
    assert "No containment" in summary
    assert "No supported cross-tab sequence" in report
    room.report["roles"]["alert_triage"]["concerns"][0]["evidence"] = []
    with pytest.raises(ValueError, match="missing_investigation_evidence"):
        render(room)


@pytest.mark.parametrize("value", ["Yes", "Unknown", "No"])
def test_decisions_follow_source_authority(value):
    room = LocalRoom(uuid4())
    record(
        room,
        1,
        "\t\tHost\tIdentity event\tAuthorized\n\tunit-01\tPrivilege grant\t" + value,
    )
    report = render(room)
    assert ("Reported as unauthorized" in report) == (value == "No")
    assert ("Reported as approved" in report) == (value == "Yes")
    assert ("Approval is unknown" in report) == (value == "Unknown")
    assert "unit-01" not in report
    assert "compromise remain unverified" in report


def test_partial_coverage_does_not_hide_urgent_review():
    room = LocalRoom(uuid4())
    record(room, 1, "Critical alert open")
    record(room, 2, "Telemetry missing")
    text = render(room)
    assert "Prompt review" in text and "Verify coverage" in text
    assert "No specific review priority" not in text
    assert "compromise is unestablished. [1]" in text
    assert "limits the assessment. [2]" in text


def test_mixed_approval_recovery_and_alert_cases():
    """Shuffle unrelated tables independently of the expected escalation."""
    from itertools import product
    from random import SystemRandom

    rng = SystemRandom()
    for grant, restore, alert, gap in product(
        ("Yes", "No", "Unknown"), ("Pass", "Fail"), ("Open", "Resolved"), (True, False)
    ):
        host = "node-" + uuid4().hex[:6]
        rows = [
            f"\t\tHost\tIdentity event\tAuthorized\n\t{host}\tPrivilege grant\t{grant}",
            f"\t\tHost\tRecovery check\tResult\tBaseline\n\t{host}\tRestore\t{restore}\tCurrent",
            f"\t\tHost\tAlert ID\tSeverity\tStatus\n\t{host}\tcase-24\tCritical\t{alert}",
        ]
        if gap:
            rows.append("Telemetry missing")
        rng.shuffle(rows)
        room = LocalRoom(uuid4())
        for tab, text in enumerate(rows, 1):
            record(room, tab, text)
        summary = render(room).split("Reported observations")[0]
        urgent = grant != "Yes" or restore == "Fail" or alert == "Open"
        assert ("Prompt review" in summary) == urgent, (rows, summary)
        assert ("reported privilege" in summary) == (grant != "Yes")
        assert ("before accepting recovery" in summary) == (restore == "Fail")
        assert ("high/critical alert severity" in summary) == (alert == "Open")
        assert ("Collection is incomplete" in render(room)) == gap
        assert host not in render(room)


def test_source_disagreements_keep_third_state_and_group_duplicates():
    from test_browser_comparisons import coverage

    room = LocalRoom(uuid4())
    for i, state in enumerate(("Missing", "Available", "Stale", "Missing")):
        record(room, i, coverage("Private", state))
    record(room, 5, coverage("Unrelated", "Stale"))
    section = render(room).split("Source comparisons")[1].split("Observed scope")[0]
    assert "Sensor delivery missing [1, 4]" in section
    assert "Sensor delivery stale [3]" in section
    assert "Sensor delivery available [2]" in section
    assert (
        "Private" not in section and "Unrelated" not in section and "[5]" not in section
    )
    record(room, 2, coverage("Unrelated", "Stale"))
    assert "Sensor delivery stale" not in render(room)
