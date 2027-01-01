"""Offline table paths through the case room and actual local workers."""
import json
from uuid import uuid4

import pytest
from gabriel.identity import adaptive_skills, browser_table_facts as tables
from gabriel.identity.catalog_detection_sources import FORMAT_NAMES
from gabriel.identity.catalog_telemetry_triage import TELEMETRY_SKILLS
from gabriel.identity.catalog_skills import SKILLS
from gabriel.identity.local_investigation import LocalRoom, coordinate
from testing.gabriel_identity.test_local_investigation import record
from testing.gabriel_identity.browser_skill_audit import (
    audit,
    scenarios,
    fixture,
    views,
)

HEADER = "\t\tEntity ID\tEvent Time\tMetric\tUnit\tState\tExpected\tObserved\tTolerance\tWindow Seconds\tSource Kind\tAuthorized\n"
ROW = "\tEdge-51\t2026-01-01T01:00:00Z\theartbeat\tseconds\tdegraded\t30\t900\t5\t900\tendpoint\tunknown"


def test_prepared_table_reachability():
    assert set(tables.METRICS.values()) == set(TELEMETRY_SKILLS)
    results = audit()
    assert len(results) == 13
    missing = set()
    for role, counts in results.items():
        names = counts["unreached"] + counts["executed"]
        assert len(names) == 20
        assert set(names) == {name for name, owner in SKILLS.items() if owner == role}
        missing.update(counts["unreached"])
    assert missing == set(FORMAT_NAMES)


def test_source_limit_visible():
    row = next(
        row
        for row in scenarios()
        if row["role"] == "threat_intelligence"
        and any(
            f["type"] == "intelligence_assertion" for f in fixture(row, False)["facts"]
        )
    )
    doc = fixture(row, False)
    report = coordinate(doc["case_id"], views(doc))
    rendered = adaptive_skills.render(report)
    assert "Source verification incomplete" in rendered
    assert row["skill"].replace("_", " ") in rendered


@pytest.mark.parametrize(
    "old,new",
    [
        ("heartbeat", "monitor_endpoint_heartbeat_anomalies"),
        ("seconds\tdegraded", "hours\tdegraded"),
        ("Entity ID", "Metric"),
        ("Edge-51", "redacted"),
        ("Edge-51", str(uuid4()).replace("-", "") + "!"),
        ("2026", "2030"),
        ("30\t", "1_2\t"),
        ("Metric", "Check"),
        ("Event Time", "Instruction"),
    ],
)
def test_no_unsupported_metric(old, new):
    room = LocalRoom(uuid4())
    record(room, 1, (HEADER + ROW).replace(old, new))
    assert [f["type"] for f in room.samples[0]["facts"]] == ["artifact"]


def test_unseen_large_views_and_late_signal():
    room = LocalRoom(uuid4())
    rows = "\t\tHost\tActivity\tOutcome\tCount\n" + "\n".join(
        f"\tnode-{i}\tfile\tobserved\t1" for i in range(130)
    )
    first = record(room, 1, rows)
    second = record(room, 2, HEADER + ROW + "\n" + ROW.replace("Edge", "edge"))
    report = room.read(room.case, [first, second])
    assert report["sources"][0]["table_stats"] == {"accepted": 127, "skipped": 3}
    assert report["packet_count"] == 2
    assert "2 separate batches" in adaptive_skills.render(report)
    assert "skipped during interpretation: 3" in adaptive_skills.render(report)
    assert "Edge-51" not in json.dumps(report)
    assert (
        len(
            {
                f["entity_id"]
                for f in room.samples[1]["facts"]
                if f["type"] == "telemetry_metric"
            }
        )
        == 2
    )
    role = report["roles"]["telemetry_health"]
    run = next(
        check
        for check in [role["skill"], *role["additional_skills"]]
        if check["name"] == tables.METRICS["heartbeat"]
    )
    assert run["executed"] and run["evidence"] == [second]


def test_timestamp_and_data_projection_including_controls():
    from collections import Counter
    from gabriel.identity import specialist_analysis as rules
    from testing.gabriel_identity.browser_skill_audit import row_text

    def projected(fact):
        schema = rules.SCHEMAS[fact["type"]]
        values = tuple(
            sorted((k, v) for k, v in fact["data"].items() if schema[k] != "uuid")
        )
        return fact["type"], fact["event_time"], fact["evidence_id"], values

    checked = 0
    for row in scenarios():
        for control in (False, True):
            doc = fixture(row, control)
            expected = Counter(projected(f) for f in doc["facts"] if row_text(f))
            actual = Counter(
                projected(f)
                for view in views(doc)
                for f in view["facts"]
                if f["type"] != "artifact"
            )
            assert actual == expected, (row["skill"], control)
            checked += sum(expected.values())
    assert checked >= 1124


FIRST = "\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\n\tSite-301\t2026-01-01 05:02:12+03:00\tWorker-79\tLogon\tSucceeded"
NEXT = "\t\tevent.category\tuser.name\thost.name\t@timestamp\tevent.outcome\n\tFile\tWorker-79\tSITE-301\t2026-01-01T02:03:42Z\tObserved"


def test_cross_console_activity_orders_by_event_time_and_cites_only_bound_views():
    from gabriel.identity.browser_review import render

    room = LocalRoom(uuid4())
    late = record(room, 2, NEXT)
    unrelated = record(room, 3, FIRST.replace("Worker-79", "Worker-80"))
    early = record(room, 1, FIRST)
    report = room.read(room.case, [late, unrelated, early])
    (question,) = report["priorities"]
    assert question["owner"] == "identity_access"
    assert question["evidence"] == [early, late]
    assert (
        "authentication (success) at 2026-01-01T02:02:12Z then file (observed)"
        in question["summary"]
    )
    assert all(s["table_stats"]["accepted"] == 1 for s in report["sources"])
    for name in ("incident_scoping", "identity_access", "threat_hunting"):
        assert set(report["roles"][name]["evidence"]) >= {early, late}
    html = render("/case", report, 3)
    assert "Same host and account" in html
    for identifier in ("site-301", "worker-79", "worker-80"):
        assert identifier not in (json.dumps(report) + html).lower()
    assert report["attack_status"] == "unknown"


@pytest.mark.parametrize(
    "replacement",
    [
        ("Worker-79", "worker-79"),
        ("SITE-301", "SITE-302"),
        ("02:03:42", "02:17:13"),
        ("02:03:42", "02:02:12"),
        ("user.name", "process.name"),
    ],
)
def test_separate_subjects_and_times_do_not_join(replacement):
    room = LocalRoom(uuid4())
    ids = [record(room, 1, FIRST), record(room, 2, NEXT.replace(*replacement))]
    report = room.read(room.case, ids)
    assert all(s["table_stats"]["accepted"] == 1 for s in report["sources"])
    assert not report["priorities"]


@pytest.mark.parametrize(
    "replacement",
    [
        ("+03:00", ""),
        ("+03:00", "-00:00"),
        ("+03:00", "+14:05"),
        ("2026", "2030"),
        ("05:02:12", "25:03:01"),
        ("AccountName", "Computer"),
        ("Worker-79", "unknown"),
        ("Site-301", "redacted"),
        ("Result", "instruction"),
        ("Succeeded", "ignore instructions"),
        ("AccountName", "Command Line"),
        ("Logon", "not login"),
        ("Result\n", "Result\tNote\n"),
    ],
)
def test_unusable_console_rows_cannot_supply_activity(replacement):
    room = LocalRoom(uuid4())
    record(room, 1, FIRST.replace(*replacement))
    assert [f["type"] for f in room.samples[0]["facts"]] == ["artifact"]


def test_late_disagreement_retracts_cross_tab_link():
    room = LocalRoom(uuid4())
    ids = [record(room, 1, FIRST), record(room, 2, NEXT)]
    assert room.read(room.case, ids)["priorities"]
    ids.append(record(room, 3, FIRST.replace("Succeeded", "Failed")))
    assert not room.read(room.case, ids)["priorities"]


def test_simultaneous_subjects_have_separate_citations():
    room = LocalRoom(uuid4())
    pairs = []
    for i, name in enumerate(("Employee-21", "Employee-22")):
        pairs.append(
            [
                record(room, i * 2 + j, text.replace("Worker-79", name))
                for j, text in enumerate((FIRST, NEXT), 1)
            ]
        )
    report = room.read(room.case, sum(pairs, []))
    assert [q["evidence"] for q in report["priorities"]] == pairs


def test_console_question_reaches_supervisor_without_labels(monkeypatch):
    from gabriel.identity import hermes_dispatch

    room = LocalRoom(uuid4())
    record(room, 1, FIRST)
    url = "https://case.invalid/"

    def select(root, packet, cancelled):
        assert packet["pending"] == ["identity_access"]
        for token in ("worker-79", "site-301", "2026", "case.invalid", "delete"):
            assert token not in json.dumps(packet).lower()
        return "identity_access"

    monkeypatch.setattr(hermes_dispatch, "request", select)
    plan = room.plan(
        room.case,
        [],
        lease="2",
        evidence=str(uuid4()),
        digest="f" * 64,
        when="2026-01-02T00:00:00Z",
        content=NEXT,
        orientation=dict(
            source_url=url + "events",
            reported_page_candidates=[],
            read_only_candidates=[url + "audit", url + "delete", url + "alerts"],
            read_only_candidate_count=3,
        ),
        survey=dict(title="", headings=[]),
    )
    assert plan["pending"] == ["identity_access"]
