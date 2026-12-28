"""Generated tabs only. Pipe the visible collector output into the isolated local room."""
import json
import sys
from hashlib import sha256
from pathlib import Path
from random import SystemRandom
from uuid import uuid4


def capture():
    from playwright.sync_api import sync_playwright

    collector = (
        Path(__file__).resolve().parents[2] / "gabriel/browser_extension/collector.js"
    ).read_text()
    inspect = (
        "()=>{"
        + collector.replace("export function", "function")
        + ";return inspectPage(true,true).content}"
    )
    random = SystemRandom()

    def table(mapping, grid):
        entries = list(mapping.items())
        random.shuffle(entries)
        if grid:

            def row(cells, role):
                return (
                    '<div role="row">'
                    + "".join(f'<span role="{role}"><b>{x}</b></span>' for x in cells)
                    + "</div>"
                )

            return (
                '<div role="grid">'
                + row([k for k, _ in entries], "columnheader")
                + row([v for _, v in entries], "gridcell")
                + "</div>"
            )
        return (
            "<table><tr>"
            + "".join(f"<th>{k}</th>" for k, v in entries)
            + "</tr><tr>"
            + "".join(f"<td><span>{v}</span></td>" for k, v in entries)
            + "</tr></table>"
        )

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            chromium_sandbox=True, args=["--disable-background-networking"]
        )
        context = browser.new_context(
            offline=True, viewport=dict(width=1600, height=900)
        )
        context.route("**/*", lambda route: route.abort())
        pages = [context.new_page() for _ in range(3)]
        for field in ("account", "program"):
            for variant in (
                "match",
                "other",
                "different_host",
                "tie",
                "extra",
                "late_conflict",
            ):
                name, device = "opaque-" + uuid4().hex[:8], "device-" + uuid4().hex[:8]
                attr, key = (
                    ("AccountName", "user.name")
                    if field == "account"
                    else ("ProcessName", "process.name")
                )
                earlier = {
                    "Computer": device,
                    "TimeGenerated": "2026-01-01T01:30:00+01:00",
                    attr: name,
                    "Event Type": "Logon" if field == "account" else "Process",
                    "Result": "Succeeded",
                }
                later = {
                    "host.name": device
                    if variant != "different_host"
                    else "device-other",
                    "@timestamp": "2026-01-01T00:30:00Z"
                    if variant == "tie"
                    else "2026-01-01T00:38:10Z",
                    key: name.upper() if variant == "other" else name,
                    "event.category": "File",
                    "event.outcome": "Observed",
                }
                if variant == "extra":
                    later["Qualifier"] = "Simulation"
                payload = [later, earlier]
                if variant == "late_conflict":
                    payload.append(dict(earlier, Result="Failed"))
                texts = []
                for i, data in enumerate(payload):
                    pages[i].set_content(
                        "<style>span,td,th{display:inline-block;padding:7px}</style><h1>Activity</h1><div hidden>SECRET</div>"
                        + table(data, i % 2)
                    )
                    text = pages[i].evaluate(inspect)
                    assert "SECRET" not in text and "\t\t" in text, text
                    texts.append(text)
                print(json.dumps([field, variant, texts]), flush=True)
        for decision in ("Yes", "No", "Unknown"):
            device = "device-" + uuid4().hex[:10]
            alert = "notice-" + uuid4().hex[:10]
            groups = [
                [
                    {"Alert ID": alert, "Severity": "Critical", "State": "Open"},
                    {"Log source": "Agent", "Coverage": "Missing"},
                    {"Identity event": "Privilege grant", "Authorized": decision},
                    {
                        "Event type": "Login",
                        "Outcome": "Failed",
                        "Count": random.randint(4, 22),
                    },
                ],
                [
                    {
                        "Cloud finding": "Policy drift",
                        "State": "Present",
                        "Authorized": "Unknown",
                    },
                    {"Response check": "Dependencies", "Passed": "No"},
                    {
                        "Recovery check": "Restore",
                        "Outcome": "Fail",
                        "Baseline": "Unknown",
                    },
                    {"Severity": "High", "Reachable": "Yes", "Mitigated": "No"},
                ],
                [{"Alert ID": alert, "Severity": "Critical", "State": "Resolved"}],
            ]
            texts = []
            for i, rows in enumerate(groups):
                random.shuffle(rows)
                markup = "".join(
                    table(dict(Host=device, **row), random.choice([True, False]))
                    for row in rows
                )
                if i == 2:
                    markup += (
                        "<p>Benign detection trial: expected miss, observed match</p><p>Indicator match valid until 2027-01-01T00:00:00Z</p><p>Memory dump SHA256: "
                        + sha256(uuid4().bytes).hexdigest()
                        + "</p>"
                    )
                pages[i].set_content(
                    "<style>span,td,th{display:inline-block;padding:7px}</style>"
                    + markup
                )
                texts.append(pages[i].evaluate(inspect))
            print(json.dumps(["team", decision, texts]), flush=True)
        browser.close()


def review():
    from gabriel.identity.local_investigation import LocalRoom
    from gabriel.identity.browser_review import render
    from gabriel.identity.service import AccessDenied

    results = []
    for line in sys.stdin:
        field, variant, texts = json.loads(line)
        room = LocalRoom(uuid4())
        refs = []
        for i, text in enumerate(texts):
            root = f"https://console-{i}.invalid/"
            ref = str(uuid4())
            refs.append(ref)
            data = dict(
                lease=str(i),
                evidence=ref,
                digest=sha256(text.encode()).hexdigest(),
                when="2026-01-02T00:00:00Z",
                content=text,
                orientation=dict(
                    source_url=root + "events",
                    reported_page_candidates=[],
                    read_only_candidates=[
                        root + "alerts",
                        root + "audit",
                        root + "hunting",
                    ],
                    read_only_candidate_count=3,
                ),
                survey=dict(title="Activity", headings=[]),
            )
            links = room.record(room.case, **data)
            report = room.read(room.case, refs)
        questions = report["priorities"]
        if field == "team":
            assert len(report["roles"]) == len(report["exchanges"]) == 13
            for role, item in report["roles"].items():
                skill = item["skill"]
                assert (
                    skill["executed"]
                    and skill["evidence"]
                    and set(skill["evidence"]) <= set(refs)
                ), (role, skill, texts)
            expected = {
                "Yes": "reported_approved",
                "No": "prompt_review",
                "Unknown": "check_scope",
            }[variant]
            assert [
                (q["state"], q["evidence"])
                for q in questions
                if q["owner"] == "identity_access"
            ] == [(expected, [refs[0]])], questions
            assert report["alert_conflicts"] and report["attack_status"] == "unknown"
            assert "device-" not in json.dumps(report).lower()
            assert "notice-" not in render("/case", report, len(refs)).lower()
        else:
            owner = "identity_access" if field == "account" else "threat_hunting"
            assert bool(questions) == (variant == "match"), (variant, questions)
            assert report["sources"][1]["table_stats"]["accepted"] == 1
            assert report["sources"][0]["table_stats"]["accepted"] == int(
                variant != "extra"
            )
            if questions:
                assert questions[0]["evidence"] == [refs[1], refs[0]]
                assert questions[0]["owner"] == owner
                assert links[1] == root + (
                    "audit" if field == "account" else "hunting"
                ), links
                assert "Same host and" in render("/case", report, len(refs))
                assert set(report["roles"][owner]["evidence"]) == set(refs)
        assert "opaque-" not in json.dumps(report).lower()
        assert report["model_used"] is False
        room.close()
        try:
            room.read(room.case, refs)
        except AccessDenied:
            pass
        else:
            raise AssertionError("Closed room still readable")
        results.append([field, variant])
        print(field, variant, "passed")
    assert len(set(map(tuple, results))) == 15
    print("12/12 timeline and 3/3 whole team cases passed")


if __name__ == "__main__":
    {"capture": capture, "review": review}[sys.argv[1]]()
