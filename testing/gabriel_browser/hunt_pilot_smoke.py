"""Synthetic UI, real Docker planner, browser requests intercepted before network."""
import html
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit, parse_qs

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tooling.scripts.gabriel_hunt_pilot import FIXTURE, PATH, Halt, run, approved_url


def exercise(browser, image, stop=False, transfer=False, supervisor=None):
    fresh = bool(
        transfer and supervisor and os.environ.get("GABRIEL_TEST_FRESH_TEAM") == "1"
    )
    counter = fresh and os.environ.get("GABRIEL_TEST_COUNTER") == "1"
    branching = fresh and os.environ.get("GABRIEL_TEST_BRANCHING") == "1"
    ctx = browser.new_context(service_workers="block")
    source = ctx.new_page()
    panel = ctx.new_page()
    calls = []

    def serve(route):
        url = route.request.url
        if not url.startswith(FIXTURE + PATH):
            return route.abort()
        q = parse_qs(urlsplit(url).query).get("q")
        if not q:
            return route.fulfill(
                content_type="text/html",
                body="""<title>Search | Splunk</title><div>Search History</div>
                <div class="search-field-wrapper"><div class="ace_editor" style="height:80px"><textarea autofocus></textarea><span class="ace_line"></span></div></div>
                <div class="search-button"><a href="#" aria-label="Search Button">Search</a></div>
                <script>
                 const area=document.querySelector('textarea'),line=document.querySelector('.ace_line');
                 document.querySelector('.ace_editor').onclick=()=>area.focus();
                 area.oninput=()=>{line.textContent=area.value.slice(0,90);const wrap=document.createElement('span');wrap.className='ace_line';wrap.textContent=String.fromCharCode(160).repeat(4)+area.value.slice(90);line.after(wrap)};
                 document.querySelector('.search-button a').onclick=e=>{e.preventDefault();location.search='?q='+encodeURIComponent('search '+area.value)};
                </script>""",
            )
        spl = q[0]
        calls.append(spl)
        assert spl.startswith("search index=*") and "head 50000" in spl
        columns = spl.split(" | table ")[1].split(" |")[0].split()
        marker = spl.split()[-1]
        assert re.fullmatch("g[a-f0-9]{10}", marker)
        values = dict(
            stream="synthetic",
            mailrows="1",
            webrows="0",
            zonerows="1",
            auditrows="1",
            outrows="2",
            device="test-71",
            kind="7",
            signal="process",
            starttime="1760000000",
            endtime="1760000060",
            count="4",
            principal="c" * 64,
            program="unit.exe",
            parent="fixture",
            hint="ordinary",
            direction="unknown",
            peer="unit.invalid",
            port="80",
        )
        rows = [values]
        if transfer:
            values.update(
                actor="fixture-user",
                sourcehost="test-71",
                pid="id",
                category="routine",
                object="sample",
            )
            if counter:
                if "outrows" in columns:
                    values["endtime"] = "1760000500"
                if "peer" in columns:
                    values["peer"] = "8.8.8.8"
                if "pairkey" in columns:
                    from hashlib import sha256

                    pair = sha256(b"test-71~8.8.8.8").hexdigest()
                    assert pair in spl and "8.8.8.8" not in spl
                    values.update(pairkey=pair, counter="bytes_out", band="MiB+",
                                  starttime="1760000130", endtime="1760000131", count="1")
            if "signal" in columns:
                values["signal"] = "process_review"
                rows.append(dict(values, device="test-82", signal="process"))
                rows.append(dict(values, device="test-93", count="9"))
            if "category" in columns:
                values.update(
                    category="user_file",
                    object="sample.txt",
                    starttime="1760000100",
                    endtime="1760000101",
                )
                from hashlib import sha256

                assert sha256(b"test-93~unit.exe").hexdigest() in spl
                assert "test-93" not in spl and "unit.exe" not in spl
                rows.append(dict(values, device="test-93"))
            if "direction" in columns:
                values.update(
                    direction="true", starttime="1760000130", endtime="1760000131"
                )
            if "access" in columns:
                values.update(access="explicit_credentials", destination="test-82")
                rows.append(
                    dict(
                        values,
                        device="test-82",
                        access="remote_login",
                        starttime="1760000080",
                        endtime="1760000081",
                    )
                )
                if supervisor:
                    alt = dict(
                        values,
                        destination="test-94",
                        starttime="1760000080",
                        endtime="1760000080",
                    )
                    rows.extend(
                        [
                            alt,
                            dict(alt, device="test-94", access="remote_login"),
                            dict(alt, device="test-94", access="share_event"),
                        ]
                    )
                    if branching:
                        # Independent devices leave a real choice after the
                        # first follow-up, whichever destination is selected.
                        import secrets

                        sender = "test-" + str(1000 + secrets.randbelow(1000))
                        target = "test-" + str(2000 + secrets.randbelow(1000))
                        other = dict(
                            values, device=sender, destination=target, sourcehost=sender
                        )
                        rows.extend(
                            [
                                other,
                                dict(
                                    other,
                                    device=target,
                                    access="remote_login",
                                    starttime="1760000105",
                                    endtime="1760000106",
                                ),
                            ]
                        )
            if "eventclass" in columns:
                values.update(
                    device=re.search(r'device="(test-[0-9]+)"',spl)[1],
                    eventclass="authentication",
                    minute=str(1760000080 // 60),
                    starttime="1760000080",
                    endtime="1760000081",
                )
                rows.append(
                    dict(
                        values,
                        eventclass="task",
                        minute=str(1760000200 // 60),
                        starttime="1760000200",
                        endtime="1760000201",
                    )
                )
        body = (
            "<title>Fixture | Splunk</title><table><tr>"
            + "".join(
                "<th>" + html.escape(marker if k == "count" else k) + "</th>"
                for k in columns
            )
            + "</tr><tr>"
            + "</tr><tr>".join(
                "".join("<td>" + row[k] + "</td>" for k in columns) for row in rows
            )
            + "</tr></table>"
        )
        if stop:
            panel.locator("#stop").click()
        route.fulfill(content_type="text/html", body=body)

    ctx.route("**/*", serve)
    extra = []
    if supervisor:
        aux = ctx.new_page()
        site = "https://secondary.invalid"

        def generated(route):
            route.fulfill(
                content_type="text/html",
                body='<h1>Monitoring</h1><a href="/alerts">Alerts</a> <a href="/events">Events</a> <a href="/delete">Delete</a>',
            )

        aux.route(site + "/**", generated)
        aux.goto(site + "/overview")
        extra = [(aux, site)]
    source.goto(FIXTURE + PATH)
    try:
        run(source, panel, FIXTURE, image)
    except Halt:
        pass
    else:
        raise AssertionError("approval missing")
    assert not calls
    from tempfile import TemporaryDirectory
    from tooling.scripts.gabriel_hunt_archive import HuntArchive
    from secrets import token_bytes
    from uuid import uuid4

    with TemporaryDirectory() as folder:
        key = token_bytes(32)
        case = uuid4().hex
        archive = HuntArchive(folder, case, FIXTURE, key, create=True)
        if transfer:
            archive.max_receipts = 7
            try:
                run(source, panel, FIXTURE, image, approved=True, search_approved=True,
                    adaptive=True, approved_search_limit=12, archive=archive, case=case)
            except Halt as exc:
                assert "archive writer" in str(exc) and not calls
            else:
                raise AssertionError("Stale archive accepted")
            del archive.max_receipts
        r = run(
            source,
            panel,
            FIXTURE,
            image,
            approved=True,
            search_approved=True,
            blocked=("lineage",) if transfer else (),
            supervisor=supervisor,
            specialist_model=supervisor.model if fresh else None,
            extra_tabs=extra,
            archive=archive,
            adaptive=transfer,
            approved_search_limit=None if transfer else 7,
            open_review=transfer,
            case=case,
        )
        reopened = HuntArchive(folder, case, FIXTURE, key, create=False)
        assert reopened.recover()["receipts"] == r["receipts"]
        if transfer:
            from tooling.scripts.gabriel_hunt_pilot import offline_report

            import json

            target = str(uuid4())
            bundle = json.loads(
                reopened.workbench_bundle(image, target, "performance_test")
            )
            if fresh:
                packet = reopened.recover()["priorities"]
                assert r["closing_review"]
                assert bundle["version"] == "aggregate-review-v7"
                assert "Gabriel · closing review" in panel.locator("#findings").inner_text()
                print("Closing recommendations", {
                    k: (v["priority"], v["owner"], v["references"])
                    for k,v in r["closing_review"]["selections"].items()
                }, flush=True)
                if counter:
                    assert r["disposition"]["priority"] == "prompt_review"
                    assert r["closing_review"]["selections"]["decision"]["priority"] == "prompt_review"
                    assert "MiB+" in panel.locator("#findings").inner_text()
                if r.get("local_comparisons"):
                    import subprocess

                    validation = subprocess.run(
                        [
                            "docker",
                            "run",
                            "--rm",
                            "--pull=never",
                            "-i",
                            "--network",
                            "none",
                            "--read-only",
                            "--cap-drop",
                            "ALL",
                            "--security-opt",
                            "no-new-privileges",
                            "--memory=384m",
                            "--cpus=1",
                            "--entrypoint",
                            "python",
                            image,
                            "-B",
                            "-c",
                            "import sys,json; from gabriel.identity.hunt_review import validate; "
                            "raw=sys.stdin.read(); case=dict(id=sys.argv[1],purpose='performance_test'); "
                            "_,body,report=validate(raw,case); assert 'Gabriel · on-device comparisons' in body; "
                            "print(json.dumps([report['local_comparisons'],report['comparison_review'],report['live_handoffs'],report['closing_review']]))",
                            target,
                        ],
                        input=json.dumps(bundle),
                        text=True,
                        check=True,
                        capture_output=True,
                        timeout=90,
                    )
                    assert json.loads(validation.stdout) == [
                        r["local_comparisons"],
                        r["comparison_review"],
                        r["live_handoffs"],
                        r["closing_review"],
                    ]
                assert bundle["priorities"] == packet
                assert "inherited" not in bundle
                assert len(packet["selected"]) == len(r["specialist_opinions"]) == 13
                assert r["focus_history"]
                assert all(
                    int(e["ref"][1:]) > packet["size"] for e in r["focus_history"]
                )
                returned = r["returned_reviews"]
                turns = r["live_handoffs"]
                assert turns and all(
                    "unavailable" not in t["requests"].values() for t in turns
                )
                assert (
                    "Specialist requests before each check"
                    in panel.locator("#findings").inner_text()
                )
                assert all(
                    set(t["offered"]) == set(r["check_sources"][f"Q{t['size']+1}"])
                    for t in turns
                )
                prior_requests = 0
                for earlier, later in zip(turns, turns[1:]):
                    if later["size"] == earlier["size"] + 1:
                        senders = {
                            sender
                            for sender, requested in earlier["requests"].items()
                            if requested == earlier["selected"]
                        }
                        assert senders <= set(later["requests"])
                        prior_requests += len(senders)
                print("Returning requests", prior_requests, flush=True)
                print("In-loop requests", turns, flush=True)
                if branching:
                    assert any(len(t["offered"]) > 1 for t in turns)
                    assert len(r["receipts"]) >= 11
                from gabriel.identity.hunt_comparison import referrals

                expected_reviewers = set(referrals(r.get("comparison_review", {}))) | {
                    role for e in r["focus_history"] for role in e["reviewers"]
                }
                assert {
                    item["review"]["role"]
                    for item in returned
                    if item["review"]["opinion"]
                } == expected_reviewers | {
                    sender
                    for t in turns
                    for sender, role in t["requests"].items()
                    if role
                    and role != "unavailable"
                    and any(
                        q["stage"] == "follow_open_" + role
                        and r["check_sources"][q["ref"]][role]
                        == r["check_sources"][f"Q{t['size']+1}"][role]
                        for q in r["receipts"][t["size"] :]
                    )
                }
                assert (
                    "Specialist reassessments"
                    in panel.locator("#findings").inner_text()
                )
                if os.environ.get("GABRIEL_TEST_COMPOSE") == "1":
                    comparisons = r["local_comparisons"]
                    assert any(
                        c["checkpoint"] < len(r["receipts"]) for c in comparisons
                    )
                    assert all(
                        c["checkpoint"] <= len(r["receipts"]) for c in comparisons
                    )
                    assert r["timeline_status"] in {"complete", "deferred"}
                    print(
                        "Saved timeline",
                        r["timeline_status"],
                        sum(c["checkpoint"] == len(r["receipts"]) for c in comparisons),
                        flush=True,
                    )
                    assert (
                        "Gabriel · on-device comparisons"
                        in panel.locator("#findings").inner_text()
                    )
                    assert len({e["recipient"] for e in r["focus_history"]}) >= 2
                    print("Model comparisons", comparisons, flush=True)
                print("On-device reassessments", len(returned), flush=True)
                print(
                    "Fresh device review",
                    packet["size"],
                    r["focus_history"],
                    flush=True,
                )
            else:
                assert bundle == dict(
                    version="aggregate-review-v1",
                    case=target,
                    purpose="performance_test",
                    run=case,
                    receipts=r["receipts"],
                )
            rebuilt = reopened.replay(image)
            assert rebuilt["focus_history"] == r["focus_history"]
            assert rebuilt.get("closing_review") == r.get("closing_review")
            assert rebuilt.get("live_handoffs") == r.get("live_handoffs")
            assert rebuilt["check_sources"] == r["check_sources"]
            assert rebuilt.get("comparison_review") == r.get("comparison_review")
            assert rebuilt.get("local_comparisons") == r.get("local_comparisons")
            snapshot = offline_report(rebuilt)
            assert "Offline replay" in snapshot and "<button" not in snapshot
            assert "Gabriel" in snapshot and "Hermes" not in snapshot
            assert all(
                rebuilt[k] == r[k]
                for k in ("roles", "challenges", "requests", "assessment", "scope")
            )
            print("Encrypted recovery and offline replay passed")
    if stop:
        assert len(calls) == 1 and not r["receipts"], (len(calls), r["status"])
    elif transfer:
        assert "read-only searches until leads are exhausted or you stop" in panel.locator("header + p.quiet").inner_text()
        assert 7 < len(calls) == len(r["receipts"]), panel.locator(
            "#status"
        ).inner_text()
        expected = "test-82"
        if supervisor:
            from tooling.scripts.gabriel_local_supervisor import WINDOW_OPTIONS

            briefs = [d["brief"] for d in r["supervision"] if "brief" in d]
            if briefs:
                assert all(
                    set(b) == {"hypothesis", "alternative", "test"} for b in briefs
                )
                assert all(b["hypothesis"] != b["alternative"] for b in briefs)
                assert "On-device hypotheses" in panel.locator("#findings").inner_text()
                print("On-device hypothesis comparisons", len(briefs), flush=True)
            decisions = [
                d["selected"]
                for d in r["supervision"]
                if d["options"] == WINDOW_OPTIONS
            ]
            assert len(decisions) == 1
            if decisions[0] == WINDOW_OPTIONS[1]:
                expected = "test-94"
        assert f'device="{expected}"' in calls[6] and all(
            "fixture-user" not in call for call in calls
        )
        req = next(q for q in r["requests"] if q["stage"]=="window")
        assert any(q["stage"].startswith("follow_") for q in r["requests"])
        assert req["verification"]["later_classes"] == ["task"]
        check = next(
            c
            for c in r["challenges"]
            if c["name"] == "test_ordered_resource_and_network_groups"
        )
        assert "2 of 2 prioritized" in panel.locator("#findings").inner_text()
        assert (
            "test-93 / unit.exe (Q2 row 3) · no matching connection"
            in panel.locator("#findings").inner_text()
        )
        refs = {q["stage"]: q["ref"] for q in r["receipts"]}
        if supervisor:
            assert r["other_views"][0]["views"] == 3
            assert r["model_used"] and r["specialist_model_used"] == fresh
            assert any(d["selected"].startswith("inspect ") for d in r["supervision"])
            assert any(d["selected"].startswith("review ") for d in r["supervision"])
            assert "Hermes" not in panel.locator("body").text_content()
            assert (
                "Gabriel · investigation decisions"
                in panel.locator("#findings").inner_text()
            )
            assert "Gabriel · review" in panel.locator("#log").inner_text()
            assert "13 specialists ran skills" in panel.locator("#log").inner_text()
            print(
                "Gabriel local decisions",
                [d["selected"] for d in r["supervision"]],
                flush=True,
            )
        assert check["examples"] == [
            ["Q2 row 1", refs["resources"] + " row 1", "Q3 row 1"]
        ]
        assert (
            f"Q2 row 1 → {refs['resources']} row 1 → Q3 row 1"
            in panel.locator("#findings").inner_text()
        )
        assert "Handoffs" in panel.locator("#findings").inner_text()
        expected_link = "matching rows" if counter else "missing inputs"
        assert (
            "Detection Engineering → Alert Triage · " + expected_link
            in panel.locator("#findings").inner_text()
        )
        if counter:
            item = next(x for x in r["exchanges"] if x["sender"] == "detection_engineering"
                        and x["recipient"] == "alert_triage")
            assert ["Q2 row 1", "Q2 row 2", "Q3 row 1"] in item["links"]
        assert "Sent · Q2" in panel.locator("#findings").text_content()
        assert "Competing explanations" in panel.locator("#findings").inner_text()
        assert "Devices and account labels" in panel.locator("#findings").inner_text()
        assert refs["access"] + " row 2" in panel.locator("#findings").text_content()
        assert "Detection Engineering · Q2" in panel.locator("#findings").inner_text()
        assert req["verification"]["repeated_authentication_groups"] == 1
        assert (
            "Identity Access → Incident Scoping" in panel.locator("#log").inner_text()
        )
        assert (
            "Later activity with the same account label: task"
            in panel.locator("#findings").inner_text()
        )
    else:
        assert (
            len(calls) == 6 == len(r["receipts"])
            and len(r["roles"]) == 13
            and r["exchanges"]
        ), (len(calls), r["status"], panel.locator("#status").inner_text())
        assert panel.locator("details").count() >= 19 and "test-71" in calls[2]
        assert "of 13 ran evidence-linked skills" in panel.locator("body").inner_text()
        assert "No skill ran" in panel.locator("body").inner_text()
    print(
        "stopped" if stop else "complete",
        len(calls),
        len(r["receipts"]),
        len(r["roles"]),
        flush=True,
    )
    if branching and os.environ.get("GABRIEL_TEST_RESTART") == "1":
        with TemporaryDirectory() as before, TemporaryDirectory() as after:
            # Freeze after a completed handoff, before the next decision.
            cutoff = r["live_handoffs"][0]["size"] + 1
            snapshot = HuntArchive(before, case, FIXTURE, key, create=True)
            snapshot.begin(FIXTURE, image, ("lineage",))
            for receipt in r["receipts"][:cutoff]:
                snapshot.append(receipt)
                if snapshot.position == packet["size"]:
                    snapshot.save_focus(packet)
            previous = r["live_handoffs"][:1]
            snapshot.finish(
                dict(
                    r,
                    status="incomplete",
                    receipts=r["receipts"][:cutoff],
                    live_handoffs=previous,
                    closing_review=None,
                    local_comparisons=[
                        c for c in r["local_comparisons"] if c["checkpoint"] < cutoff
                    ],
                )
            )
            source.goto(FIXTURE + PATH)
            aux.goto(site + "/overview")
            n = len(calls)
            new_archive = HuntArchive(
                after, case, FIXTURE, token_bytes(32), create=True
            )
            with TemporaryDirectory() as memory, type(supervisor)(
                supervisor.image, supervisor.model, memory, case, [FIXTURE, site]
            ) as restarted:
                result = run(
                    source,
                    ctx.new_page(),
                    FIXTURE,
                    image,
                    approved=True,
                    search_approved=True,
                    blocked=("lineage",),
                    supervisor=restarted,
                    specialist_model=supervisor.model,
                    extra_tabs=extra,
                    archive=new_archive,
                    adaptive=True,
                    open_review=True,
                    approved_search_limit=None,
                    case=case,
                    resume_from=snapshot,
                )
            assert not result["interruption"], result["interruption"]
            assert result["live_handoffs"][:1] == previous
            assert result["live_handoffs"][1]["size"] == cutoff
            assert result["receipts"][:cutoff] == r["receipts"][:cutoff]
            assert len(calls) - n == len(r["receipts"]) - cutoff
            assert new_archive.replay(image)["live_handoffs"] == result["live_handoffs"]
            print(
                "Fresh supervisor resumed at",
                cutoff,
                "new checks",
                len(calls) - n,
                flush=True,
            )
    if transfer:
        # Seal a seven-table prefix and continue in a new, isolated archive.
        with TemporaryDirectory() as before, TemporaryDirectory() as after, TemporaryDirectory() as final:
            prefix = HuntArchive(before, case, FIXTURE, key, create=True)
            prefix.begin(FIXTURE, image, ("lineage",))
            saved = r["receipts"][:7]
            for receipt in saved:
                prefix.append(receipt)
            prefix.finish(dict(receipts=saved, status="incomplete"))
            from gabriel.identity.hunt_reasoning import guidance, observations
            snapshot = prefix.replay(image)
            ref = list(observations(snapshot)).index("explicit credential use group observed")+1
            priority = guidance(snapshot,[dict(role="identity_access", status="review", opinion=dict(
                reference=f"E{ref}", hypothesis="May be administration", alternative="Could be misuse",
                question="Was this session authorized?"))])
            device = supervisor and os.environ.get("GABRIEL_TEST_DEVICE_TEAM") == "1"
            if device:
                priority = None
            for directory in (after, final):
                initial = len(calls)
                inherited = prefix.recover()["receipts"]
                source.goto(FIXTURE + PATH)
                resumed_panel = ctx.new_page()
                output = HuntArchive(
                    directory, case, FIXTURE, token_bytes(32), create=True
                )
                continued = run(
                    source,
                    resumed_panel,
                    FIXTURE,
                    image,
                    approved=True,
                    search_approved=True,
                    blocked=("lineage",),
                    archive=output,
                    adaptive=True,
                    approved_search_limit=None,
                    open_review=True,
                    case=case,
                    resume_from=prefix,
                    priorities=priority if directory == after else None,
                    specialist_model=supervisor.model
                    if device and directory == after
                    else None,
                )
                if device and directory == after:
                    assert continued["specialist_model_used"]
                    rows = continued["specialist_opinions"]
                    priority = guidance(snapshot, rows)
                    print(
                        "Device selections",
                        len(priority["selected"]),
                        "peer reviews",
                        sum(bool(r["prior"]) for r in rows),
                        "focus",
                        len(continued["focus_history"]),
                        flush=True,
                    )
                    assert len(priority["selected"]) == 13, [
                        r["role"] for r in rows if not r["opinion"]
                    ]
                    assert any(
                        "alert_triage" in event["reviewers"]
                        for event in continued["focus_history"]
                    )
                    assert (
                        "Specialist hypotheses"
                        in resumed_panel.locator("#findings").inner_text()
                    )
                assert continued["inherited"] == len(inherited)
                assert continued["receipts"][: len(inherited)] == inherited
                assert prefix.recover()["receipts"] == inherited
                checked=output.replay(image)
                assert checked["inherited"] == len(inherited)
                assert output.recover()["priorities"] == priority
                assert checked["focus_history"] == continued["focus_history"]
                assert "previously verified tables" in resumed_panel.locator("#findings").inner_text()
                sent = calls[initial:]
                assert len(sent) == len(continued["receipts"]) - len(inherited)
                assert all("eventclass" in spl or (counter and "pairkey" in spl) for spl in sent)
                assert bool(sent) == (directory == after)
                print("Continuation", len(inherited), "saved,", len(sent), "new searches", flush=True)
                prefix = output
    ctx.close()


def general(browser):
    ctx = browser.new_context(service_workers="block")
    tab = ctx.new_page()
    panel = ctx.new_page()
    origin = "https://information.invalid"
    pages = {
        "/": "<h1>Markets</h1><span><template shadowrootmode='open'><span><template shadowrootmode='open'><a href='/quote/XYZ/'>Stock</a><button role='tab'>Reports</button></template></span></template></span><form><span><template shadowrootmode='open'><a href='/news'>News</a></template></span></form><a href='/trade'>Trade</a><a href='https://external.invalid/news'>News</a>",
        "/quote/XYZ/": "<h1>Stock price</h1><p>XYZ $12.00 +2.5%</p><a href='/quote/XYZ/financials/'>Earnings</a>",
        "/quote/XYZ/financials/": "<h1>Quarterly earnings</h1><p>Revenue $40.2M</p>",
    }
    visited = []

    def serve(route):
        visited.append(route.request.url)
        route.fulfill(
            content_type="text/html",
            body="<title>Markets and finance</title>"
            + pages.get(urlsplit(route.request.url).path, ""),
        )

    ctx.route("**/*", serve)
    tab.goto(origin + "/")
    try:
        run(tab, panel, origin, approved=True, search_approved=True)
    except Halt:
        pass
    else:
        raise AssertionError("unexpected vendor search capability")
    r = run(tab, panel, origin, approved=True)
    assert visited == [origin + x for x in pages], visited
    assert r["surface"]["component_controls"] == 2
    assert "Financial markets" in r["views"][0]["topic"]
    assert "1 positive" in r["views"][1]["summary"]
    assert "Revenue $40.2M" in panel.locator("#log").inner_text()
    print(
        "Finance fixture: 3 observations, no trade, no cross-site navigation or vendor search",
        flush=True,
    )
    ctx.close()


def unavailable(browser):
    ctx = browser.new_context(service_workers="block")
    origin = "https://portal.invalid"
    seen = []

    def serve(route):
        seen.append(route.request.url)
        if len(seen) == 1:
            return route.fulfill(
                content_type="text/html", body='<a href="/alerts">Alerts</a>'
            )
        route.fulfill(status=502, body="DO-NOT-RENDER")

    ctx.route("**/*", serve)
    source, panel = ctx.new_page(), ctx.new_page()
    source.goto(origin + "/")
    try:
        run(source, panel, origin, approved=True)
    except RuntimeError as exc:
        assert str(exc) == "View 2 unavailable (HTTP 502)"
    else:
        raise AssertionError("navigation should stop")
    assert seen == [origin + "/", origin + "/alerts"]
    assert (
        "HTTP 502) · stopped before any search" in panel.locator("#status").inner_text()
    )
    assert "DO-NOT-RENDER" not in panel.locator("body").inner_text()
    ctx.close()
    print("Unavailable section stopped before any search", flush=True)


def menus(browser):
    from tempfile import TemporaryDirectory
    from gabriel.identity.surface_memory import SurfaceMemory

    origin = "https://portal.invalid"
    html = """<title>Operations</title><h1>System health</h1>
    <button id="menu" aria-haspopup="menu">Modules</button>
    <nav hidden><a href="/devices">Devices</a></nav>
    <span id="tab-name">Metrics</span>
    <button role="tab" id="t" aria-labelledby="tab-name" style="height:22px;width:22px"></button>
    <button aria-haspopup="menu" aria-labelledby="tab-name" id="bad">Delete</button>
    <span id="other-label">Delete</span>
    <button aria-haspopup="menu" aria-labelledby="other-label" id="bad2">Menu</button>
    <section hidden id="metrics">Latency 50 ms</section>
    <input type="search" value="secrets-do-not-store">
    <button id="remove" aria-haspopup="menu">Delete</button>
    <aside style="overflow:auto;height:80px"><div style="height:155px"></div><a href="/alerts">Alerts</a></aside>
    <details><summary>Overview</summary>uptime</details>
    <form><button aria-haspopup="menu">Reports</button></form>
    <a href="https://other.invalid/data">Data</a>
    <script>
    document.querySelector('#menu').onclick=()=>setTimeout(()=>document.querySelector('nav').hidden=false,620);
    document.querySelector('#t').onclick=()=>{document.querySelector('#metrics').hidden=false;document.querySelector('#t').setAttribute('aria-selected','true')};
    for (const item of document.querySelectorAll('#bad,#bad2')) item.onclick=()=>location.href='/delete';
    document.querySelector('#remove').onclick=()=>location.href='/delete';
    </script>"""
    with TemporaryDirectory() as root:
        for run_id in range(2):
            ctx = browser.new_context(service_workers="block")
            seen = []

            def serve(route):
                seen.append(route.request.url)
                route.fulfill(
                    content_type="text/html",
                    body=html
                    if route.request.url == origin + "/"
                    else "<title>Devices</title>",
                )

            ctx.route("**/*", serve)
            tab = ctx.new_page()
            panel = ctx.new_page()
            tab.goto(origin + "/")
            r = run(tab, panel, origin, approved=True, memory_root=root, case="fixture")
            s = r["surface"]
            assert (
                s["kinds"]["input"] == 1 and s["kinds"]["tab"] == 1 and s["views"] == 3
            ), s
            assert s["accessible_names"] == 1, s
            assert "Devices" in s["inspections"][0]["sections"]
            assert any("Tab · Metrics" in a for a in s["actions"])
            assert s["reobserved"] > 0 if run_id else s["reobserved"] == 0
            assert seen == [origin + "/", origin + "/alerts", origin + "/devices"], seen
            ctx.close()
        memory = SurfaceMemory(root, "fixture", origin)
        raw = memory.path.read_text()
        assert not any(
            token in raw
            for token in ("secrets-do-not-store", "/devices", origin, "Metrics")
        )
        assert not SurfaceMemory(root, "unrelated", origin).read()
        assert not SurfaceMemory(root, "fixture", origin + ".other").read()
        assert any(
            row["destination"] and row["source"] != row["destination"]
            for row in memory.read().values()
        )
        assert s["interactions"] >= s["verified_changes"] > 0
        memory.update([], blind=True)
        assert memory.path.read_text() == raw
        memory.forget()
        assert not memory.path.with_suffix(".blind.json").exists()
        assert not memory.read()
        print(
            "Menus, tabs, disclosures, exclusion of forms and destructive controls, persistent scope and forget passed",
            flush=True,
        )


if __name__ == "__main__":
    for unsafe in (
        "| collect index=bad",
        "| outputlookup x",
        "| delete",
        "| inputlookup x",
    ):
        try:
            approved_url(
                FIXTURE, "index=* earliest=0 latest=now | head 50000 " + unsafe
            )
        except Halt:
            pass
        else:
            raise AssertionError
    with sync_playwright() as pw:
        b = pw.chromium.launch(
            chromium_sandbox=True, args=["--disable-background-networking"]
        )
        unavailable(b)
        menus(b)
        general(b)
        if len(sys.argv) == 4:
            from tempfile import TemporaryDirectory
            from tooling.scripts.gabriel_local_supervisor import Supervisor

            with TemporaryDirectory() as home, Supervisor(
                sys.argv[2],
                sys.argv[3],
                home,
                "generated",
                [FIXTURE, "https://secondary.invalid"],
            ) as supervisor:
                exercise(b, sys.argv[1], transfer=True, supervisor=supervisor)
        else:
            exercise(b, sys.argv[1], transfer=True)
        exercise(b, sys.argv[1])
        exercise(b, sys.argv[1], True)
        b.close()
