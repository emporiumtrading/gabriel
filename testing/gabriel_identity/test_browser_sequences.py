"""Cross-view evidence trials with local, fictional identifiers."""
import json
from types import SimpleNamespace
from uuid import uuid4
import pytest
from gabriel.identity import browser_review
from gabriel.identity.local_investigation import LocalRoom, coordinate
from testing.gabriel_identity.test_local_investigation import record


def row(
    category,
    minute,
    trace="f3" * 16,
    *,
    host="desk-44",
    account="staff-08",
    outcome="Observed",
    key="trace.id",
):
    return f"\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\t{key}\n\t{host}\t2026-01-01T07:{minute:02}:00Z\t{account}\t{category}\t{outcome}\t{trace}"


def script(room, trace="f3" * 16, key="Trace ID"):
    return [
        record(room, i, row(category, minute, trace, key=key))
        for i, (category, minute) in enumerate(
            [("Network", 12), ("File", 8), ("Logon", 1), ("Process", 5)], 1
        )
    ]


@pytest.mark.parametrize(
    "key,trace",
    [("trace.id", "fa" * 16), ("Trace ID", "aa" * 16), ("LogonId", "0x827AB")],
)
def test_order_scope_citations_and_reconstruction(key, trace):
    room = LocalRoom(uuid4())
    refs = script(room, trace, key)
    report = room.read(room.case, refs)
    brief = report["incident_brief"]
    (group,) = brief["sequences"]
    assert group["state"] == "ordered"
    assert brief["action"] == "Investigate sequence"
    assert [s["category"] for s in group["steps"]] == [
        "authentication",
        "process",
        "file",
        "network",
    ]
    assert [s["evidence"] for s in group["steps"]] == [[refs[i]] for i in (2, 3, 1, 0)]
    assert report["attack_status"] == "unknown"
    assert (
        coordinate(room.case, list(reversed(room.samples)))["incident_brief"] == brief
    )
    html = browser_review.render("/case", report, len(refs))
    assert "Investigation summary" in html
    for ref in refs:
        assert "/case/evidence/" + ref in html
    for value in (trace, "desk-44", "staff-08"):
        assert value.lower() not in (json.dumps(report) + html).lower()


def test_interleaved_trace_on_same_host_cannot_bridge_an_account():
    room = LocalRoom(uuid4())
    a = record(room, 1, row("Process", 1))
    b = record(room, 2, row("File", 4, "f4" * 16))
    c = record(room, 3, row("Network", 2, host="other-33"))
    assert not room.read(room.case, [a, b, c])["incident_brief"]
    d = record(room, 4, row("File", 8))
    (group,) = room.read(room.case, [a, b, c, d])["incident_brief"]["sequences"]
    assert group["evidence"] == [a, d]


@pytest.mark.parametrize(
    "change",
    [
        dict(minute=12, outcome="Blocked"),
        dict(minute=10, account="another-22"),
        dict(minute=32),
    ],
)
def test_late_counterevidence_withdraws_sequence_then_refresh_recovers(change):
    room = LocalRoom(uuid4())
    refs = script(room)
    prior = room.read(room.case, refs)["incident_brief"]
    late = record(room, 5, row("Network", **change))
    report = room.read(room.case, refs + [late])
    assert report["incident_brief"]["action"] == "Reconcile sources"
    (disputed,) = report["incident_brief"]["sequences"]
    assert disputed["state"] == "disputed" and not disputed["steps"]
    assert late in disputed["evidence"]
    assert report["event_questions"][0]["owner"] == "incident_scoping"
    replace = record(room, 5, "Overview")
    assert room.read(room.case, refs + [replace])["incident_brief"] == prior


def test_mirrors_do_not_inflate_steps_and_failed_actions_remain_visible():
    room = LocalRoom(uuid4())
    refs = script(room)
    refs.append(record(room, 5, row("Network", 12)))
    refs.append(record(room, 6, row("File", 14, outcome="Blocked")))
    brief = room.read(room.case, refs)["incident_brief"]
    (group,) = brief["sequences"]
    assert len(group["steps"]) == 5
    assert group["steps"][3]["evidence"] == [refs[0], refs[4]]
    assert "failed or was blocked" in group["detail"]
    assert group["steps"][-1]["outcome"] == "blocked"


@pytest.mark.parametrize(
    "key,value",
    [
        ("TraceId", "0" * 32),
        ("trace.id", "opaque"),
        ("Session ID", "Token-99001"),
        ("Logon ID", "0x3e7"),
        ("Logon ID", "0x0"),
        ("Trace ID", "ff" * 17),
    ],
)
def test_invalid_bindings_never_downgrade_to_label_match(key, value):
    room = LocalRoom(uuid4())
    refs = script(room, value, key)
    report = room.read(room.case, refs)
    assert not report["incident_brief"] and not report["priorities"]
    assert not any(sample["reported_events"] for sample in room.samples)


def test_prior_run_passes_unresolved_roles_without_prior_case_text(monkeypatch):
    room = LocalRoom(uuid4())
    refs = script(room)
    refs.append(record(room, 5, "Telemetry missing"))
    refs.append(
        record(room, 6, "\t\tIdentity Event\tAuthorized\n\tPrivilege grant\tNo")
    )
    brief = room.read(room.case, refs)["incident_brief"]
    assert brief["action"] == "Prompt review" and brief["evidence"] == [refs[-1]]
    assert brief["coverage_gap"]
    conn = SimpleNamespace(
        execute=lambda *args: SimpleNamespace(
            fetchall=lambda: [dict(item, source_label="old") for item in room.samples]
        )
    )
    monkeypatch.setattr(browser_review, "read_view", lambda *args: args[-1])
    pending = []
    browser_review.previous_gaps(
        None,
        conn,
        SimpleNamespace(organization_id=uuid4()),
        room.case,
        "new",
        pending=pending,
    )
    assert pending == ["identity_access", "threat_hunting", "telemetry_health"]


def test_shared_program_cannot_link_distinct_accounts():
    room = LocalRoom(uuid4())
    a = record(room, 1, row("Process", 1, "viewer.exe", key="ProcessName"))
    b = record(
        room, 2, row("File", 2, "viewer.exe", key="ProcessName", account="staff-17")
    )
    assert not room.read(room.case, [a, b])["event_questions"]
    c = record(room, 2, row("File", 2, "viewer.exe", key="ProcessName"))
    assert room.read(room.case, [a, c])["event_questions"]


def test_shuffled_concurrent_traces_with_one_late_correction():
    """Grade against the generated source order, without supplying it to the room."""
    import os
    import random

    seed = int(os.environ.get("GABRIEL_SEQUENCE_SEED", "4171"))
    rng = random.Random(seed)
    for trial in range(32):
        room = LocalRoom(uuid4())
        inputs = {str(uuid4()): [] for _ in range(6)}
        expected = {}
        for _ in range(rng.randint(2, 4)):
            trace = "%032x" % rng.getrandbits(128)
            categories = rng.sample(["Logon", "Process", "File", "Network"], 3)
            times = sorted(rng.sample(range(16), 3))
            chain = []
            for minute, category, ref in zip(times, categories, rng.sample(list(inputs), 3)):
                outcome = rng.choice(["Blocked", "Observed", "Failed", "Succeeded"])
                normalized = {"Failed": "failure", "Succeeded": "success"}
                chain.append((ref, normalized.get(outcome, outcome.lower())))
                inputs[ref].append(row(category, minute, trace, outcome=outcome))
            expected[trace] = tuple(chain)
        refs = []
        for tab, (ref, rows) in enumerate(inputs.items(), 1):
            if rows:
                rng.shuffle(rows)
                table = rows[0] + "".join("\n" + r.split("\n")[1] for r in rows[1:])
                refs.append(record(room, tab, table, evidence=ref))

        def check(action):
            brief = room.read(room.case, refs)["incident_brief"]
            assert brief["action"] == action, (seed, trial)
            ordered = [
                tuple((s["evidence"][0], s["outcome"]) for s in group["steps"])
                for group in brief["sequences"]
                if group["state"] == "ordered"
            ]
            assert sorted(ordered) == sorted(expected.values()), (seed, trial)
            return brief

        check("Investigate sequence")
        target = rng.choice(list(expected))
        withdrawn = expected.pop(target)
        late = record(room, 13, row("File", 8, target, account="staff-97"))
        refs.append(late)
        brief = check("Reconcile sources")
        (dispute,) = [g for g in brief["sequences"] if g["state"] == "disputed"]
        assert set(dispute["evidence"]) == {late, *(ref for ref, _ in withdrawn)}
