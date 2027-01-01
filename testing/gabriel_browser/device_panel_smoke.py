"""Render the extension panel on a synthetic Workbench feed with no network."""
from pathlib import Path
from playwright.sync_api import sync_playwright

URL = "https://browser.invalid/cases/synthetic/connect-tab"
REF = "f07b29b5-5d6d-4126-95c2-78fda2593d25"


def run():
    script = (
        Path(__file__).resolve().parents[2] / "gabriel/browser_extension/worker.js"
    ).read_text()
    picker = script[script.index("async function casePicker(") :]
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            chromium_sandbox=True, args=["--disable-background-networking"]
        )
        context = browser.new_context(
            service_workers="block", viewport={"width": 390, "height": 844}
        )
        page = context.new_page()
        feed = dict(pending=1, results={})
        summary = {}
        tabs, sources, tokens = [], [], []
        timing = []
        traces = []
        checks = []
        followup = dict(
            owner="threat_hunting",
            reviewer="dfir_evidence",
            result="interrupted",
            summary="The process was blocked.",
            evidence=[REF],
        )

        def handle(route):
            if route.request.url == URL:
                route.fulfill(
                    content_type="text/html",
                    body='<main id="local-room"><p id="room-status"></p><section id="room-results"></section></main>',
                )
            elif route.request.url == URL + "/feed":
                route.fulfill(
                    json=dict(
                        tabs=tabs,
                        report=dict(
                            revision=1
                            + len(summary)
                            + len(timing)
                            + len(traces)
                            + len(checks),
                            incident_brief=summary or None,
                            view_coverage=dict(
                                candidates=9,
                                uncaptured=3,
                                roles=dict(identity_access=2),
                                unassigned=1,
                            ),
                            roles={},
                            sources=sources,
                            token_reviews=tokens,
                            exchanges=[],
                            correlations=[],
                            device_reviews=feed,
                            traces=traces,
                            deliveries=[
                                dict(
                                    summary="Matching delivery.",
                                    operation_link=dict(
                                        summary="Verify the delivered object.", evidence=[REF, target],
                                        timeline=[dict(time="10:02", description="Network operation", evidence=[target])],
                                    ),
                                    identity_link=dict(
                                        summary="Check reported access.", evidence=[target, REF],
                                        timeline=[
                                            dict(time="10:04",description="Sender · sent",evidence=[REF]),
                                            dict(time="10:06",description="Receiver · received",evidence=[target]),
                                        ],
                                    ),
                                    open_comparison=dict(owner="dfir_evidence", question="Does the receipt agree?", evidence=[REF, target]),
                                    evidence=[REF, target],
                                    positions={REF: [2], target: [1]},
                                )
                            ]
                            if checks
                            else [],
                            authorization_checks=checks,
                            timing_checks=timing,
                            priorities=[
                                *timing[1:],
                                dict(
                                    owner="identity_access",
                                    summary="Approval is unknown.",
                                    evidence=[REF],
                                ),
                            ],
                        ),
                    )
                )
            else:
                route.abort()

        context.route("**/*", handle)
        page.goto(URL)
        page.evaluate("(" + picker + ")(location.href)")
        page.get_by_text("1 pending", exact=False).wait_for(timeout=5000)
        assert (
            page.get_by_text("3 without a recorded capture", exact=False).count() == 1
        )
        assert page.get_by_text("Other views (1)", exact=False).count() == 1
        feed.update(
            pending=0,
            results=dict(
                identity_access=dict(
                    state="ready",
                    step="Verify the access grant and expiry",
                    evidence=[REF],
                )
            ),
        )
        page.get_by_text("Verify the access grant", exact=False).wait_for(timeout=8000)
        assert page.locator("a").count() == 2
        assert all(
            a.get_attribute("href") == "/cases/synthetic/evidence/" + REF
            for a in page.locator("a").all()
        )
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        target = "f0d24880-953a-4bfa-a117-ef3a10acb878"
        question = dict(
            sender="detection_engineering",
            recipient="telemetry_health",
            step="Check for parser or rule drift",
            evidence=[REF],
        )
        feed["followups"] = [question]
        page.get_by_text("awaiting evidence", exact=False).wait_for(timeout=8000)
        question.update(returned=target, checks=[])
        page.get_by_text("no check cited", exact=False).wait_for(timeout=8000)
        question.update(return_review=dict(state="unlinked", evidence=[REF, target]))
        page.get_by_text("no check linked to this request", exact=False).wait_for(timeout=8000)
        explanation = page.get_by_text("No match to the original subject", exact=False)
        assert [a.get_attribute("href") for a in explanation.locator("a").all()] == [
            "/cases/synthetic/evidence/" + ref for ref in (REF, target)
        ]
        question.pop("return_review")
        question.update(checks=["diagnose_siem_ingestion_pipeline"])
        page.get_by_text("Checks citing this view", exact=False).wait_for(timeout=8000)
        assert (
            page.locator("a").last.get_attribute("href")
            == "/cases/synthetic/evidence/" + target
        )
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        question.update(
            inquiry=True,
            return_review=dict(state="additional", observation="Sensor delivery stale"),
        )
        label = page.get_by_text("New observation for this subject", exact=False)
        label.wait_for(timeout=8000)
        assert "Sensor delivery stale" in label.inner_text()
        question.update(return_review=dict(state="repeated"))
        page.get_by_text("Previously observed record", exact=True).wait_for(
            timeout=8000
        )
        assert not label.count()
        question.update(return_review=dict(state="field_match",observation="Receipt object identifier agrees.",evidence=[REF,target]))
        line = page.get_by_text("Reported fields agree", exact=False)
        line.wait_for(timeout=8000)
        assert line.locator("a").evaluate_all("nodes=>nodes.map(a=>a.getAttribute('href'))") == [
            "/cases/synthetic/evidence/" + ref for ref in (REF,target)
        ]
        page.get_by_text("Field checked", exact=False).wait_for(timeout=8000)
        question.pop("inquiry")
        question.pop("return_review")
        feed.update(
            challenge_pending=0,
            challenge_unavailable=1,
            challenges=[
                dict(
                    sender="detection_engineering",
                    recipient="identity_access",
                    step="Verify change approval",
                    evidence=[REF, target],
                )
            ],
        )
        page.get_by_text("Alternative explanations", exact=True).wait_for(timeout=8000)
        assert [link.get_attribute("href") for link in page.locator("a").all()] == [
            "/cases/synthetic/evidence/" + ref
            for ref in (REF, REF, REF, target, REF, target)
        ]
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        feed["comparisons"] = [
            dict(
                state="disputed",
                summary="Approval reports disagree.",
                evidence=[REF, target],
            )
        ]
        comparison = page.get_by_text("Approval reports disagree.", exact=False)
        comparison.wait_for(timeout=8000)
        assert comparison.locator("a").count() == 2
        feed["comparisons"] = [
            dict(state="unresolved", summary="Check the subject.", evidence=[])
        ]
        page.get_by_text("Check the subject.", exact=False).wait_for(timeout=8000)
        assert not comparison.count()
        summary.update(
            action="Investigate sequence",
            detail="Verify the clocks.",
            evidence=[REF, target],
            coverage_gap=True,
            omitted=0,
            sequences=[
                dict(
                    binding="trace identifier",
                    outcome_checks=[dict(owner="threat_hunting", summary="Compare destinations.", evidence=[REF, target])],
                    detail="Review event order.",
                    evidence=[REF, target],
                    omitted=0,
                    steps=[
                        dict(
                            time="2026-01-01T04:02:00Z",
                            category="process",
                            outcome="observed",
                            evidence=[REF],
                        ),
                        dict(
                            time="2026-01-01T04:05:00Z",
                            category="network",
                            outcome="blocked",
                            evidence=[target],
                            activity_rows={target:[3, 5]},
                        ),
                    ],
                )
            ],
        )
        blocked = page.get_by_text("network (blocked)", exact=False)
        blocked.wait_for(timeout=8000)
        check = page.get_by_text("Compare destinations.", exact=False)
        assert [a.get_attribute("href") for a in check.locator("a").all()] == [
            "/cases/synthetic/evidence/" + key for key in (REF, target)
        ]
        summary["sequences"][0].pop("outcome_checks")
        rows = page.get_by_text("Validated activity rows 3, 5", exact=False)
        assert rows.locator("a").get_attribute("href") == "/cases/synthetic/evidence/" + target
        assert (
            blocked.locator("a").get_attribute("href")
            == "/cases/synthetic/evidence/" + target
        )
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        sources.append(dict(
            tab="test", evidence=REF, capabilities=[], leads=[], counts=[], when="12:00",
            routing=dict(observed=4, eligible=2, supervision=dict(
                lead="threat_hunting", recipient="dfir_evidence", prior=[], gaps=[],
                resumed_referral=True, mapping="partial", resume_question="Verify clock precision.",
                specialist_question=dict(sender="detection_engineering",
                    recipient="telemetry_health", step="Check for parser or rule drift"),
            )),
        ))
        tokens.append(dict(
            summary="Verify the reported revocation.", evidence=[target, REF],
            later_attempt=dict(summary="Later success reported.", evidence=[REF]),
            model_review="The model and evidence checks disagree.",
            timeline=[
                dict(time="12:01", description="Status revoked", evidence=[target]),
                dict(time="12:02", description="Use succeeded", evidence=[REF]),
            ],
        ))
        tabs.append(dict(id="test", current=True, captures=1, expires="12:30"))
        summary["sequences"][0]["inferred"] = True
        summary["provisional"] = True
        candidate = page.get_by_text("Provisional table rows 3, 5", exact=False)
        candidate.wait_for(timeout=8000)
        assert not rows.count()
        decision = page.get_by_text("Field verification at capture", exact=False)
        assert "threat hunting" in decision.inner_text()
        referral = page.get_by_text("Check for parser or rule drift.", exact=False)
        assert "Gabriel also suggested threat hunting." in referral.inner_text()
        assert "Resumed from prior case evidence" in referral.inner_text()
        assert referral.locator("a").get_attribute("href") == "/cases/synthetic/evidence/" + REF
        resumed = page.get_by_text("Prior case question · Verify clock precision.", exact=False)
        assert resumed.locator("a").get_attribute("href") == "/cases/synthetic/evidence/" + REF
        assert decision.locator("a").get_attribute("href") == "/cases/synthetic/evidence/" + REF
        for text, ref in [("Status revoked",target), ("Use succeeded",REF),("Later success reported.",REF)]:
            link = page.get_by_text(text, exact=False).locator("a")
            assert link.get_attribute("href") == "/cases/synthetic/evidence/" + ref
        disagreement=page.get_by_text("model and evidence checks disagree",exact=False)
        assert disagreement.locator("a").count()==2
        tokens.clear()
        tabs.clear()
        sources.clear()
        assert candidate.locator("a").get_attribute("href") == "/cases/synthetic/evidence/" + target
        summary.update(
            action="Reconcile sources",
            detail="Resolve conflicting reports.",
            revision=2,
        )
        summary["sequences"][0].update(detail="Conflicting outcomes.", steps=[])
        page.get_by_text("Conflicting outcomes.", exact=False).wait_for(timeout=8000)
        assert not disagreement.count() and not resumed.count() and not referral.count()
        assert not page.get_by_text("Later success reported.",exact=False).count()
        assert not page.get_by_text("Token history", exact=True).count()
        assert not blocked.count() and not rows.count() and not candidate.count()
        feed.update(
            handoffs=[
                dict(question, evidence=[REF, target]),
                dict(question, evidence=[target]),
            ]
        )
        page.get_by_text("Delegation after review", exact=True).wait_for(timeout=8000)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        second = page.get_by_text("Evidence path 2", exact=False)
        assert (
            second.locator("a").get_attribute("href")
            == "/cases/synthetic/evidence/" + target
        )
        feed.update(handoffs=[])
        page.get_by_text("Delegation after review", exact=True).wait_for(
            state="detached", timeout=8000
        )
        feed.update(
            inquiries=[
                dict(
                    question,
                    evidence=[REF, target],
                    observations=["Sensor delivery stale", "Sensor delivery available"],
                    routine="Delay during maintenance",
                    concern="Extended collection outage",
                )
            ]
        )
        label = page.get_by_text("Questions from paired observations", exact=True)
        label.wait_for(timeout=8000)
        for status, ref in (("stale", REF), ("available", target)):
            assert (
                page.get_by_text("Sensor delivery " + status, exact=False)
                .locator("a")
                .get_attribute("href")
                == "/cases/synthetic/evidence/" + ref
            )
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        feed["inquiries"][0].update(
            observations=["Network step and sender share a trace", "Matching sender and receipt"],
            observation_evidence=[[REF, target], [target]],
            transfer_positions={target: [1, 4]},
        )
        line = page.get_by_text("Network step and sender", exact=False)
        line.wait_for(timeout=8000)
        assert line.locator("a").evaluate_all(
            "nodes=>nodes.map(a=>a.getAttribute('href'))"
        ) == ["/cases/synthetic/evidence/" + r for r in (REF, target)]
        assert page.get_by_text("Validated transfer records 1, 4", exact=False).locator("a").get_attribute("href") == "/cases/synthetic/evidence/" + target
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        feed.update(inquiries=[])
        label.wait_for(state="detached", timeout=8000)
        timing.extend(
            [dict(summary="Original prediction unsupported.", evidence=[REF]), followup]
        )
        page.get_by_text("Timing hypotheses", exact=True).wait_for(timeout=8000)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert page.get_by_text("The process was blocked.", exact=False).count() == 1
        assert (
            page.get_by_text(
                "Digital forensics · The process was blocked.", exact=False
            )
            .locator("a")
            .get_attribute("href")
            == "/cases/synthetic/evidence/" + REF
        )
        assert (
            page.get_by_text("Original prediction unsupported.", exact=False).count()
            == 1
        )
        timing.clear()
        page.get_by_text("Timing hypotheses", exact=True).wait_for(
            state="detached", timeout=8000
        )
        traces.append(
            dict(
                summary="Check service delegation.",
                evidence=[target, REF],
                steps=[
                    dict(description="1. start · Host 1", evidence=[REF]),
                    dict(description="2. from step 1 · Host 2", evidence=[target]),
                ],
            )
        )
        page.get_by_text("Reported system traces", exact=True).wait_for(timeout=8000)
        for label, ref in (
            ("1. start · Host 1", REF),
            ("2. from step 1 · Host 2", target),
        ):
            assert (
                page.get_by_text(label, exact=False).locator("a").get_attribute("href")
                == "/cases/synthetic/evidence/" + ref
            )
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        traces.clear()
        page.get_by_text("Reported system traces", exact=True).wait_for(
            state="detached", timeout=8000
        )
        checks.append(
            dict(
                summary="No matching authorization decision was validated on the selected audit page.",
                evidence=[REF, target],
            )
        )
        followup = page.get_by_text("Identity follow-up", exact=False)
        followup.wait_for(timeout=8000)
        comparison = page.get_by_text("Open comparison", exact=False)
        assert "Does the receipt agree?" in comparison.inner_text()
        assert comparison.locator("a").count() == 2
        assert followup.locator("a").evaluate_all(
            "nodes=>nodes.map(a=>a.getAttribute('href'))"
        ) == ["/cases/synthetic/evidence/" + r for r in (REF, target)]
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        for position, ref in ((2, REF), (1, target)):
            assert (
                page.get_by_text(f"Validated transfer records {position}", exact=False)
                .locator("a")
                .get_attribute("href")
                == "/cases/synthetic/evidence/" + ref
            )
        for label, ref in (("Sender · sent",REF), ("Receiver · received",target), ("Network operation", target)):
            link = page.get_by_text(label, exact=False).locator("a")
            assert link.get_attribute("href") == "/cases/synthetic/evidence/" + ref
        checks.clear()
        followup.wait_for(state="detached", timeout=8000)
        assert not comparison.count()
        assert not page.get_by_text("Linked observations", exact=False).count()
        browser.close()
        print("Mobile panel refreshed pending, unsupported and cited follow-ups")


if __name__ == "__main__":
    run()
