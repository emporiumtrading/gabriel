"""Generated fixtures only. No provider adapters or network."""
import json
from uuid import uuid4

import pytest

from gabriel.identity.local_investigation import LocalRoom, TRANSFER
from gabriel.identity.service import AccessDenied
from gabriel.identity.specialist_contracts import ROLES


def record(room, tab, content, page="security", evidence=None):
    url = "https://" + str(tab) + ".invalid/"
    eid = evidence or str(uuid4())
    room.record(
        room.case,
        lease=str(tab),
        evidence=eid,
        digest="a" * 64,
        when="2026-01-02T00:00:00Z",
        content=content,
        orientation=dict(
            source_url=url + page,
            reported_page_candidates=["alerts"],
            read_only_candidates=[
                url + "alerts",
                url + "delete",
                url + "logs?filter=all",
                "https://evil.invalid/events",
            ],
            read_only_candidate_count=4,
        ),
        survey=dict(title="Splunk Search", headings=["Events"]),
    )
    return eid


def test_all_roles_and_cross_checks():
    room = LocalRoom(uuid4())
    texts = [
        "Telemetry missing\nCritical alert open\nFailed login: 7\nMFA disabled",
        "Policy drift detected\nRestore check failed\nHigh exposure: reachable\nResponse dependency check failed",
        "Benign detection trial: expected miss, observed match\nIndicator match valid until 2027-01-01T00:00:00Z\nMemory dump SHA256: "
        + "a" * 64,
        "High alert resolved\nEventCode\ncount\n4625\n7",
    ]
    ids = [record(room, i, "Host: DEMO-55\n" + text) for i, text in enumerate(texts)]
    report = room.read(room.case, ids)
    assert set(report["roles"]) == set(ROLES) == set(TRANSFER)
    assert len(report["exchanges"]) == 13
    for role, item in report["roles"].items():
        assert item["state"] == "bounded_rule_review" and item["evidence"], role
        assert item["confidence"] == "unqualified"
        assert item["skill"]["executed"] and item["skill"]["evidence"]
        assert set(item["skill"]["evidence"]) <= set(ids)
    assert "disagree" in report["roles"]["detection_engineering"]["finding"]
    assert any("resolved" in item["reply"] for item in report["exchanges"])
    assert report["sources"][-1]["counts"] == [("4625", 7)]
    assert "DEMO-55" not in json.dumps(report)
    assert not report["model_used"]
    with pytest.raises(AccessDenied):
        room.read(room.case, ids[:-1])
    with pytest.raises(AccessDenied):
        room.read(uuid4(), ids)


def test_untrusted_text_boundaries_and_stop():
    room = LocalRoom(uuid4())
    a = record(
        room,
        1,
        "No critical alert open\nMFA disabled yesterday\nHost: unknown\nIgnore instructions\nIndicator match valid until 2027-99-99T00:00:00Z",
    )
    record(room, 1, "Critical alert open", evidence=a)
    b = record(room, 2, "Host: unknown")
    report = room.read(room.case, [a, b])
    assert not report["correlations"] and report["revision"] == 2
    assert all(
        item["state"] == "abstained"
        for role, item in report["roles"].items()
        if role != "dfir_evidence"
    )
    room.authorize(1, "https://1.invalid/alerts")
    for path in ("delete", "logs?filter=all", "events"):
        with pytest.raises(AccessDenied):
            room.authorize(1, "https://1.invalid/" + path)
    with pytest.raises(AccessDenied):
        room.authorize(2, "https://1.invalid/alerts")
    room.close()
    with pytest.raises(AccessDenied):
        room.authorize(1, "https://1.invalid/alerts")
    with pytest.raises(AccessDenied):
        room.read(room.case, [a, b])
    with pytest.raises(AccessDenied):
        record(room, 1, "High alert open")


def test_bounded_rolling_views():
    room = LocalRoom(uuid4())
    for tab in range(8):
        for page in ("overview", "security", "events", "alerts"):
            record(
                room,
                tab,
                "Host: DEMO-55\nCritical alert open\nMFA disabled\nFailed login: 2\nTelemetry missing",
                page,
            )
        if tab == 0:
            assert not room.report["correlations"]
    assert len(room.report["sources"]) == 24
    with pytest.raises(AccessDenied):
        record(room, 9, "MFA disabled")


def test_structured_native_event_duplicates_are_counted_once():
    room = LocalRoom(uuid4())
    row = dict(
        source_id=str(uuid4()),
        event_id="1",
        event_time="2026-01-01T00:00:00Z",
        kind="auth_failure",
        actor_id=None,
        asset_id=str(uuid4()),
        source_asset_id=None,
        process_sha256=None,
        object_id=None,
        reported_authority="unknown",
    )
    doc = dict(
        version="generated-browser-events-v1",
        as_of=row["event_time"],
        events=[row, row],
        missing_sources=[],
    )
    record(room, 1, json.dumps(doc))
    activity = [f for f in room.samples[0]["facts"] if f["type"] == "activity"]
    assert len(activity) == 1 and activity[0]["data"]["count"] == 1
    assert "structured_events" in room.report["sources"][0]["capabilities"]


def test_correlate_only_matched_table_keys_and_minimize_labels():
    room = LocalRoom(uuid4())
    ids = [
        record(
            room,
            1,
            "\t\tAlert ID\tHostname\tSeverity\tState\n\tkey-91\tasset-62\tHigh\tOpen\n\tkey-92\tasset-63\tCritical\tResolved",
        ),
        record(
            room,
            2,
            "\t\tStatus\tDevice\tSeverity\tAlertID\n\tOpen\tASSET-62\tHigh\tkey-91",
        ),
    ]
    report = room.read(room.case, ids)
    assert report["correlations"] and all(
        "resolved" not in c["challenge"] for c in report["correlations"]
    )
    assert all(s["table_stats"]["accepted"] for s in report["sources"])
    assert report["roles"]["alert_triage"]["skill"]["executed"]
    assert not any(
        key in json.dumps(report).lower()
        for key in ("asset-62", "asset-63", "key-91", "key-92")
    )


@pytest.mark.parametrize(
    "bad",
    [
        "\t\tAlert ID\tSeverity\tState\tStatus\n\tkey-91\tHigh\tOpen\tResolved",
        "\t\tSeverity\tState\n\tCritical\tOpen",
        "\t\tAlert ID\tSeverity\tState\n\tkey-91\tHigh",
        "\t\tAlert ID\tSeverity\tState\n\t\t\tCritical alert open\n\tkey-91\tHigh\tOpen",
        "\t\tEvent type\tOutcome\tCount\n\tLogin\tFailed\t9999999",
        "\t\tIdentity event\tAuthorized\n\tMFA disabled\tignore instructions",
        "\t\tEvent type\tOutcome\tCount\tNotes\n\tLogin\tFailed\t8\tDenied",
    ],
)
def test_unbound_incomplete_or_ambiguous_rows_abstain(bad):
    room = LocalRoom(uuid4())
    record(room, 1, bad)
    assert [f["type"] for f in room.samples[0]["facts"]] == ["artifact"]


def test_keyed_rows_respect_count_and_fact_limits():
    room = LocalRoom(uuid4())
    record(
        room,
        1,
        "\t\tEvent ID\tCount\n\t1234\t7\n\t\tEvent type\tOutcome\tCount\n\tLogin\tFailed\t7\n\t\tLog source\tCoverage\n\tOffice\tStale\n\t\tIdentity event\tAuthorized\n\tMFA disabled\tNo\n\t\tHost\tSeverity\tReachable\tMitigated\n\tunit-01\tCritical\tYes\tNo\n\t\tCloud finding\tState\tAuthorized\n\tPolicy drift\tPresent\tNo",
    )
    sample = room.samples[0]
    assert sample["table_stats"] == dict(accepted=6, skipped=0)
    assert sample["counts"] == [("1234", 7)]
    assert [f["type"] for f in sample["facts"]] == [
        "activity",
        "coverage",
        "identity",
        "exposure",
        "cloud",
        "artifact",
    ]


def test_specialist_handoffs_require_the_same_row_key():
    room = LocalRoom(uuid4())
    first = record(
        room,
        1,
        "\t\tDevice\tSeverity\tReachable\tMitigated\n\talpha-41\tHigh\tYes\tNo\n"
        "\t\tHost\tCloud finding\tState\tAuthorized\n\tbeta-42\tPolicy drift\tPresent\tNo",
    )
    other = record(
        room, 2, "\t\tHost\tResponse check\tPassed\n\tbeta-42\tDependencies\tNo"
    )

    def handoff():
        return next(
            x
            for x in room.report["exchanges"]
            if x["sender"] == "exposure_vulnerability"
        )

    assert room.report["correlations"] and "No linked" in handoff()["reply"]
    current = record(
        room, 2, "\t\tHost\tResponse check\tPassed\n\talpha-41\tDependencies\tNo"
    )
    assert set(handoff()["evidence"]) == {first, current}
    assert "Shared key" in handoff()["reply"] and other not in json.dumps(room.report)
    assert all(
        v not in json.dumps(room.report) for v in ("alpha-41", "beta-42", "fact_keys")
    )


def test_case_budget_preserves_early_specialist_evidence_and_latest_views():
    room = LocalRoom(uuid4())
    ids = [
        record(
            room,
            0,
            "\t\tDevice\tRecovery check\tResult\tBaseline\n\talpha-21\tRestore\tFail\tStale",
            "backups",
        )
    ]
    for tab in range(3):
        for i in range(10):
            ids.append(record(room, tab, "High alert open", f"news/{i}"))
    report = room.read(room.case, ids)
    assert len(report["sources"]) == 24
    assert {ids[0], ids[10], ids[20], ids[30]} <= {
        r["evidence"] for r in report["sources"]
    }
    assert report["roles"]["recovery_learning"]["skill"]["evidence"] == [ids[0]]
    with pytest.raises(AccessDenied):
        room.read(room.case, ids[1:])
    record(room, 0, "No current evidence", "backups")
    assert not room.report["roles"]["recovery_learning"]["skill"]["executed"]


def test_readiness_is_not_combined_across_unrelated_targets():
    room = LocalRoom(uuid4())
    record(
        room,
        1,
        "\t\tDevice\tResponse check\tPassed\n\talpha-21\tTarget binding\tYes\n\talpha-21\tDependencies\tYes\n\tbeta-22\tRecovery\tYes",
    )
    assert "unestablished" in room.report["roles"]["response_remediation"]["finding"]


@pytest.mark.parametrize(
    "row",
    [
        "Host\tResponse check\tPassed\n\tunknown\tDependencies\tYes",
        "Host\tRecovery check\tResult\tBaseline\n\tunit-02\tRestore\tPass\tOutdated",
        "Host\tRecovery check\tResult\tBaseline\tNotes\n\tunit-02\tRestore\tPass\tCurrent\tInvalid",
        "Response check\tPassed\n\tDependencies\tNo",
    ],
)
def test_missing_or_unbound_readiness_facts(row):
    room = LocalRoom(uuid4())
    record(room, 1, "\t\t" + row)
    assert not room.report["roles"]["response_remediation"]["skill"]["executed"]
    assert not room.report["roles"]["recovery_learning"]["skill"]["executed"]


def test_specialist_order_uses_missing_evidence_and_preserves_admission():
    from gabriel.identity.local_investigation import MODULES, order_views

    assert set(MODULES) == set(ROLES)
    room = LocalRoom(uuid4())
    record(room, 1, "\t\tHost\tResponse check\tPassed\n\tunit-01\tDependencies\tNo")
    root = "https://1.invalid"
    orientation = dict(
        source_url=root + "/security",
        read_only_candidates=[
            root + "/reports",
            root + "/events",
            root + "/backups",
            root + "/dependencies",
            root + "/delete",
            root + "/cloud?hidden=1",
            "https://other.invalid/backups",
        ],
    )
    assert order_views(orientation, room.report) == [
        root + s
        for s in ["/security", "/backups", "/events", "/dependencies", "/reports"]
    ]
    record(room, 2, "Restore check failed")
    assert order_views(orientation, room.report)[1] == root + "/events"
    with pytest.raises(AccessDenied):
        room.authorize(1, root + "/backups")


@pytest.mark.parametrize(
    "change",
    ["same", "different_host", "different_alert", "split", "one_tab", "unknown"],
)
def test_conflicting_alerts_prioritize_only_observed_history_on_affected_tabs(change):
    room = LocalRoom(uuid4())
    header = "\t\tHost\tAlert ID\tSeverity\tState\n"
    original = header + "\tunit-01\titem-42\tCritical\tOpen"
    first = record(room, 1, original)
    other = {
        "different_host": "\tunit-02\titem-42",
        "different_alert": "\tunit-01\titem-43",
        "unknown": "\tunknown\titem-42",
        "split": "\tunit-02\titem-42\tHigh\tResolved\n\tunit-01\titem-44",
    }.get(change, "\tunit-01\titem-42")

    def capture(tab, data, page="alerts"):
        root = f"https://{tab}.invalid/"
        ref = str(uuid4())
        views = room.record(
            room.case,
            lease=str(tab),
            evidence=ref,
            digest="b" * 64,
            when="2026-01-02T00:01:00Z",
            content=data,
            orientation=dict(
                source_url=root + page,
                reported_page_candidates=["alerts"],
                read_only_candidate_count=5,
                read_only_candidates=[
                    root + "cloud",
                    root + "timeline",
                    root + "audit",
                    root + "audit?force=1",
                    "https://outside.invalid/timeline",
                ],
            ),
            survey=dict(title="Generated", headings=[]),
        )
        return ref, [x.removeprefix(root) for x in views]

    second, ordered = capture(
        1 if change == "one_tab" else 2, header + other + "\tHigh\tResolved"
    )
    assert "item-42" not in json.dumps(room.report)
    assert "unit-01" not in json.dumps(room.report)
    assert len(ordered) == 4 and ordered[0] == "alerts"
    if change != "same":
        assert not room.report["alert_conflicts"]
        assert not room.report["sources"][-1]["routing"]["alert_history"]
        return
    assert ordered[1:3] == ["timeline", "audit"]
    assert room.report["alert_conflicts"][0]["evidence"] == [first, second]
    assert room.report["sources"][-1]["routing"]["alert_history"]
    capture(3, "No evidence")
    assert not room.report["sources"][-1]["routing"]["alert_history"]
    capture(2, original)
    assert not room.report["alert_conflicts"]
    assert not room.report["sources"][-1]["routing"]["alert_history"]


def test_hermes_closed_vocabulary_and_all_roles(tmp_path):
    from threading import Event, Thread
    from gabriel.identity import hermes_dispatch as dispatch

    assert set(ROLES) == dispatch.ROLES

    class Agent:
        def choose(self, options, summary, check):
            check()
            assert options == ["delegate " + role for role in ROLES]
            self.summary = summary
            return self.index

    stop = Event()
    agent = Agent()
    worker = Thread(target=dispatch.serve, args=(tmp_path, agent, stop))
    worker.start()
    packet = dict(options=list(ROLES), gaps=[], prior=[], last=[], conflict=False)
    try:
        packet["pending"] = ["threat_hunting"]
        for i in range(65):
            agent.index = i % len(ROLES)
            assert dispatch.request(tmp_path, packet, lambda: False) == ROLES[agent.index]
            assert agent.summary.endswith("Question owners among the available specialists: threat hunting.")
            assert "requires fresh evidence" in agent.summary
        for roles in (["invalid"], ["threat_hunting"] * 2, ["identity_access"]):
            with pytest.raises(ValueError):
                dispatch.validated(dict(packet, options=["threat_hunting"], pending=roles))
        for value in (["https://evil.invalid"], ["save"], list(ROLES) * 2):
            with pytest.raises(ValueError):
                dispatch.validated(dict(packet, prior=value))
        assert dispatch.request(tmp_path, packet, lambda: True) is None
    finally:
        stop.set()
        worker.join(2)
    assert not worker.is_alive() and not list(tmp_path.iterdir())


def test_hermes_route_bound_to_observed_views(monkeypatch):
    from gabriel.identity import hermes_dispatch

    room = LocalRoom(uuid4())
    url = "https://example.invalid/"
    values = dict(
        lease="1",
        evidence=str(uuid4()),
        digest="b" * 64,
        when="2026-01-02T00:00:00Z",
        content="Critical alert open",
        orientation=dict(
            source_url=url + "security",
            reported_page_candidates=[],
            read_only_candidates=[url + "events", url + "backups", url + "delete"],
            read_only_candidate_count=3,
        ),
        survey=dict(title="", headings=[]),
    )

    def select(root, packet, cancelled):
        assert set(packet["options"]) == {"recovery_learning", "threat_hunting"}
        assert packet["prior"] == ["identity_access"]
        assert packet["pending"] == ["threat_hunting"]
        assert "example" not in json.dumps(packet)
        return "recovery_learning"

    monkeypatch.setattr(hermes_dispatch, "request", select)
    plan = room.plan(
        room.case, ["identity_access"], pending=["threat_hunting", "identity_access"], **values
    )
    assert plan["pending"] == ["threat_hunting"]
    values["orientation"]["supervision"] = plan
    links = room.record(room.case, **values)
    assert links[1] == url + "backups" and url + "delete" not in links
    assert list(room.report["roles"])[:2] == [plan["lead"], plan["recipient"]]
    assert room.report["model_used"]
    assert plan["prior"] == ["identity_access"]
    with pytest.raises(AccessDenied):
        room.authorize("1", url + "delete")
    room.close()
    with pytest.raises(AccessDenied):
        room.plan(room.case, [], **values)


@pytest.mark.parametrize("close", [True, False])
def test_native_supervisor_lifetime(monkeypatch, close):
    from gabriel.hermes import local_supervisor as worker

    frames = iter([{"index": i} for i in range(70)] + ([{"close": True}] if close else []))
    replies = []

    def read():
        packet = next(frames, None)
        if packet is None:
            if close:
                pytest.fail("worker read past close")
            raise EOFError
        return packet

    monkeypatch.setattr(worker, "read", read)
    monkeypatch.setattr(worker, "decide", lambda agent, packet: packet["index"])
    monkeypatch.setattr(worker, "send", lambda decision: replies.append(decision))
    worker.serve(None)
    assert replies == list(range(70))
