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
