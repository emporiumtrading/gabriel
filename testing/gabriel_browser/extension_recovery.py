"""Instrument a disposable MV3 build against generated pages and a loopback HTTPS gateway."""
import base64
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import shutil
from socketserver import ThreadingMixIn
import ssl
import subprocess
import sys
from threading import Thread
import time
from uuid import UUID, uuid4

from gabriel.identity.service import AuthenticationDenied
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.sync_api import sync_playwright

from gabriel.identity import browser_review, hermes_dispatch
from gabriel.identity.browser_gateway import BrowserGateway, BrowserGatewayGroup, ticket_digest
from gabriel.identity.local_investigation import LocalRoom, has_review
from testing.gabriel_browser.nested_case_loop import EXT, site
from testing.gabriel_browser.postgres_recovery import local_model


class Listener(ThreadingMixIn, WSGIServer):
    daemon_threads = False


class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


@contextmanager
def endpoint(root, gateways):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
            .not_valid_after(now+timedelta(hours=1)).add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False).sign(key, hashes.SHA256()))
    pin = base64.b64encode(sha256(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    pem = root / "loopback.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(pem)
    counts = Counter()

    def application(env, start):
        env["wsgi.url_scheme"] = "https"
        operation = env["PATH_INFO"].split("/")[-1]
        def status(code, headers):
            counts[(operation, int(code[:3]))] += 1
            if not code.startswith("200"):
                print("Gateway rejection", operation, code, file=sys.stderr)
            return start(code, headers)
        if not gateways:
            start("503 Service Unavailable", [])
            return [b""]
        return BrowserGatewayGroup(gateways)(env, status)

    with make_server("127.0.0.1", 0, application, server_class=Listener, handler_class=Quiet) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}", pin, counts
        finally:
            server.shutdown()
            thread.join()


# Private worker bindings only. No external message listeners or page bridge.
TEST_HOOK = """
globalThis.exercise = {
 select: async url => {
   await ready;
   const [tab] = await chrome.tabs.query({url});
   return channel(String(tab.id)).handle({operation:"select", browser:"chrome", account:"Offline operator"});
 },
 pair: ({id,endpoint,ticket}) => channel(String(id)).handle({operation:"pair",endpoint,ticket}),
 start: async leases => startGroup(await records(), {leases,approved:true,ai_approved:false,inspectMenus:true},epoch),
 advance: async () => Promise.all((await records()).filter(row=>row.monitoring?.enabled &&
   row.monitoring.queue.some(url=>!row.monitoring.layouts?.[url])).map(row=>channel(row.id).tick())),
 status: async () => (await records()).map(row=>({enabled:row.monitoring?.enabled, error:row.monitoring?.error,
    captures:row.monitoring?.captures, visited:Object.keys(row.monitoring?.layouts || {}).length,
    total:row.monitoring?.queue?.length})),
 stop: stopAll
};
"""


def drive(root, state, service, token, room, pages):
    extension = shutil.copytree(EXT, root / "fixture-extension")
    manifest = json.loads((extension / "manifest.json").read_text())
    manifest.pop("optional_host_permissions")
    manifest["host_permissions"] = ["https://127.0.0.1/*", "https://desk-0.invalid/*", "https://desk-1.invalid/*"]
    (extension / "manifest.json").write_text(json.dumps(manifest))
    # The fixture advances the production tick explicitly. A second wall clock
    # tick could start a revisit between the coverage and route snapshots.
    script = extension / "worker.js"
    contents = script.read_text()
    guard = 'if (alarm.name!=="gabriel-review") return;'
    assert contents.count(guard) == 1
    script.write_text(contents.replace(guard, "return; // Manual fixture clock"))
    with script.open("a") as worker:
        worker.write(TEST_HOOK)
    # Observe the queue immediately before and after the production hint
    # function. Keep URLs in the disposable worker and compare visits locally.
    channel = extension / "channel.js"
    source = channel.read_text()
    signature = "export function applyReviewHints(queue,start,layouts,hints) {"
    assert source.count(signature) == 1
    channel.write_text(source.replace(signature, """
globalThis.routeAudit = [];
export function applyReviewHints(queue,start,layouts,hints) {
  const before = queue[start];
  const result = applyHintsObserved(queue,start,layouts,hints);
  globalThis.routeAudit.push({before,after:queue[start],hints:hints || []});
  return result;
}
function applyHintsObserved(queue,start,layouts,hints) {"""))
    gateways, rejected, visited = [], [], []

    def intercept(route):
        req = route.request
        if req.url in pages and req.method == "GET":
            visited.append(req.url)
            return route.fulfill(content_type="text/html", body=(
                "<!doctype html><title>Operations</title><p>Offline operator</p><h1>Operations</h1>" + pages[req.url]))
        if req.url.startswith(target + "/v1/browser/"):
            return route.continue_()
        rejected.append(req.resource_type)
        return route.abort()

    with endpoint(root, gateways) as (target, pin, counts), sync_playwright() as driver:
        context = driver.chromium.launch_persistent_context(str(root / "profile"), executable_path=state["chromium"],
            headless=False, viewport={"width": 2600, "height": 1300}, args=[
                "--headless=new", "--disable-background-networking", "--no-proxy-server",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--ignore-certificate-errors-spki-list=" + pin,
                "--disable-extensions-except=" + str(extension), "--load-extension=" + str(extension)])
        try:
            context.route("**/*", intercept)
            worker = (context.service_workers or [context.wait_for_event("serviceworker", timeout=12000)])[0]
            deadline = time.monotonic() + 12
            while not worker.evaluate("()=>Boolean(globalThis.exercise)"):
                if time.monotonic() >= deadline:
                    raise TimeoutError("Extension worker did not initialize")
                time.sleep(.05)
            for i in range(2):
                url = f"https://desk-{i}.invalid/overview"
                context.new_page().goto(url)
                selection = worker.evaluate("url=>exercise.select(url)", url)
                scope = selection["context"]
                scope["document_id"] = str(UUID(scope["document_id"]))
                task = service.create_browser_task(token, "Offline discovery", 900, 32)
                lease = service.issue_browser_lease(token, task["id"], room.case, scope, ttl_seconds=900,
                            share_observations=True, monitoring_approved=True, discovery_approved=True)
                ticket = "gbc1_" + secrets.token_urlsafe(32)
                gateway = BrowserGateway(service, token, lease.token, dict(context=scope, endpoint=target,
                    extension_origin=selection["extension_origin"], ticket_digest=ticket_digest(ticket), lease_id=str(lease.id)))
                gateway.local_room = room
                gateways.append(gateway)
                worker.evaluate("args=>exercise.pair(args)", dict(id=scope["tab_id"], endpoint=target, ticket=ticket))
            worker.evaluate("ids=>exercise.start(ids)", ",".join(g.lease_id for g in gateways))
            for _ in range(len(pages)):
                status = worker.evaluate("()=>exercise.status()")
                print("Coverage", status, file=sys.stderr)
                assert len(status) == 2 and all(row["enabled"] for row in status)
                if all(row["visited"] == row["total"] for row in status):
                    break
                worker.evaluate("()=>exercise.advance()")
            assert not rejected and set(visited) == set(pages)
            assert len(room.samples) == len(pages)
            assert counts["observe", 200] == counts["orientation-review", 200] == len(pages)
            assert counts["navigation-complete", 200] >= len(pages) - 2
            audit = worker.evaluate("()=>globalThis.routeAudit")
            assert audit
            changes, visits = [], []
            for i in range(2):
                prefix = f"https://desk-{i}.invalid/"
                actual = [url for url in visited if url.startswith(prefix)]
                visits.append([url.split("/")[-1] for url in actual])
                decisions = [row for row in audit if row["before"].startswith(prefix)]
                assert [row["after"] for row in decisions] == actual, (decisions, actual)
                for position, row in enumerate(decisions):
                    if row["before"] != row["after"]:
                        assert row["after"] in row["hints"] and row["before"] in actual[position + 1:]
                        changes.append(dict(tab=i, visit=position + 1, deferred=row["before"].split("/")[-1],
                                            selected=row["after"].split("/")[-1]))
            worker.evaluate("()=>exercise.stop()")
            assert counts["disconnect", 200] == 2
            result = dict(visits=visits, route_checks=len(audit), changes=changes, pages=len(pages), claims=counts["claim", 200], disconnected=counts["disconnect", 200],
                          moves=counts["navigation-complete", 200], captures=counts["observe", 200])
            result["rejected_after_stop"] = 0
            for gateway in gateways:
                history = service.list_browser_observations(token, gateway.lease_id)
                assert history["complete"] and all(row["state"] == "captured" for row in history["observations"])
                payload = dict(schema_version=1, operation="browser.observe", request_id=str(uuid4()),
                               sequence=len(history["observations"]) + 1, context=gateway.context,
                               observed_at=datetime.now(timezone.utc).isoformat(), visibility="partial",
                               client_minimized=True, content="Stopped-" + uuid4().hex)
                try:
                    service.observe_browser(token, gateway._peer, payload)
                except AuthenticationDenied as error:
                    assert str(error) == "invalid_browser_credential"
                    result["rejected_after_stop"] += 1
                else:
                    raise AssertionError("Capture accepted after Stop")
                assert service.list_browser_observations(token, gateway.lease_id) == history
            return result
        finally:
            context.close()


class TraceRoom(LocalRoom):
    """Record only the role pair of live questions accepted during navigation."""

    def __init__(self, case):
        super().__init__(case)
        self.accepted = []

    def _track(self, item, samples, questions, candidates):
        super()._track(item, samples, questions, candidates)
        if "evidence" not in item and questions:
            url, = candidates
            for q in questions:
                self.accepted.append(dict(page=url.split("/")[-1], sender=q["sender"], recipient=q["recipient"]))


def trial(root, state, service, token):
    if not state.get("native_image") or "trial" in state:
        return _trial(root, state, service, token)
    from threading import Event
    from unittest.mock import patch
    from tooling.scripts.gabriel_workbench_team import running, ready

    priority, reviews = root/"priority", root/"reviews"
    for directory in (priority, reviews):
        directory.mkdir(mode=0o700)
    stop = Event()
    with (running(state["native_image"], Path(state["model"]), Path(state["reviewer"]),
                  priority, reviews, stop) as team, ready(root),
          patch.dict(os.environ, GABRIEL_DEVICE_QUEUE=str(reviews), GABRIEL_HERMES_QUEUE=str(priority))):
        result = _trial(root, state, service, token)
        if stop.is_set() or not all(team.completed[role] for role in hermes_dispatch.ROLES):
            raise RuntimeError("Missing native specialist participation")
        result["trial"]["native_decisions"] = dict(team.completed)
        return result


def _trial(root, state, service, token):
    if "trial" in state:
        result = state["trial"]
        text = browser_review.history(service, token, result["case"], result["run"], download=True)
        assert sha256(text.encode()).hexdigest() == result["digest"]
        print("Reproduced identical report after database and application restart", file=sys.stderr)
        return state
    condition = state["condition"]
    anonymous = condition == "anonymous"
    if anonymous:
        condition = "denied"
    peers = condition in ("peers", "peer-conflict", "peer-scope", "peer-depth")
    permission, action, recommendation = {
        "peer-depth": (None, "Verify expanded scope" if state.get("model") else "Verify cross-host activity", None),
        "peer-scope": (None, "Verify expanded scope" if state.get("model") else "Verify cross-host activity", None),
        "peers": (None, "Verify cross-host activity", None),
        "peer-conflict": (None, "Reconcile sources", None),
        "denied": ("denied", "Prompt review", "escalate"),
        "approved": ("approved", "Verify approved scope", "scope"),
        "disputed": ("unknown", "Reconcile sources", "reconcile"),
        "urgent-dispute": ("unknown", "Prompt review", "reconcile"),
    }[condition]
    pages, keys = state.get("fixture") or site(condition if condition != "disputed" else "denied", condition == "disputed")
    if anonymous:
        from testing.gabriel_browser.anonymous_activity import incident
        from testing.gabriel_browser.nested_case_loop import markup
        opaque, labeled, _, _, _, rows = incident()
        pages["https://desk-0.invalid/incidents"] += markup(opaque)
        pages["https://desk-1.invalid/evidence"] += markup(labeled)
        keys = (*keys, *rows[0][:3])
    case = service.create_case(token, "Two-tab offline exercise")["id"]
    reviewer = None
    if state.get("reviewer") and not state.get("native_image"):
        queue = root / "reviews"
        queue.mkdir(mode=0o700)
        os.environ["GABRIEL_DEVICE_QUEUE"] = str(queue)
        reviewer = subprocess.Popen([sys.executable, "-B", "tooling/scripts/gabriel_device_review.py",
                                     str(queue), state["reviewer"]], stdout=subprocess.DEVNULL)
    room = TraceRoom(case)
    try:
        with local_model(room, None if state.get("native_image") else state.get("model")):
            result = drive(root, state, service, token, room, pages)
            refs = {s["evidence"] for s in room.samples}
            deadline = time.monotonic() + 125
            while True:
                snapshot = room.read(room.case, refs)
                reviews = snapshot.get("device_reviews", {})
                if not any(reviews.get(k) for k in ("pending","challenge_pending","handoff_pending","inquiry_pending")):
                    break
                if time.monotonic() > deadline:
                    raise TimeoutError("Pending specialist reviews")
                time.sleep(.2)
            result["accepted_questions"] = room.accepted
            # A selected route is not proof of an answer. Count only returns
            # with current evidence and a recipient check, separately by origin.
            followups = reviews.get("followups", [])
            # Count native replies only if the returned record is included in
            # the two independent votes. Keep these separate from navigation.
            result["paired_reviews"] = [
                dict(sender=d["sender"], peer=d["peer"], first=d["first"], second=d["second"],
                     choice=d["choice"], permission=q["transfer_review"])
                for q in followups if q.get("transfer_review")
                for d in reviews.get("decisions", ())
                if d["sender"] == q["sender"] and d["peer"] == q["recipient"]
                and d["evidence"] == [*q["evidence"], q["returned"]]
                and set(d["evidence"]) <= refs
            ]
            result["reviewed_returns"] = [
                dict(sender=q["sender"], recipient=q["recipient"], retained=bool(q.get("retained")))
                for q in followups if not q.get("transfer_review") and q.get("returned") in refs and q.get("checks")
                and set(q["evidence"]) <= refs and q["returned"] not in q["evidence"]
            ]
            result["mapped_routes"] = len({(s["tab"], page) for s in room.samples
                                            for page, owner in s.get("candidates", {}).items() if owner})
            result["checks"] = sorted(r for r,v in snapshot["roles"].items() if has_review(v))
            result["reviews"] = sorted(r for r,v in reviews.get("results", {}).items() if v["state"] == "ready")
            assert set(result["checks"]) == hermes_dispatch.ROLES
            if reviewer or state.get("native_image"):
                assert set(result["reviews"]) == hermes_dispatch.ROLES, result["reviews"]
            assert snapshot["incident_brief"]["action"] == action, snapshot["incident_brief"]["action"]
            text = browser_review.history(service, token, case, room.run_id, download=True)
            html = browser_review.history(service, token, case, room.run_id)
            assert action in text and not any(k in text for k in keys)
            if peers:
                group, = [g for g in snapshot["peer_activity"] if g["state"] != "open"]
                assert not snapshot["deliveries"]
                assert snapshot["attack_status"] == "unknown"
                assert group["state"] == ("candidate" if condition != "peer-conflict" else "disputed")
                assert set(group["evidence"]) <= set(snapshot["incident_brief"]["evidence"])
                if condition == "peer-conflict":
                    assert "Endpoint outcomes disagree" in group["summary"]
                    assert "Reconcile the endpoint records" in snapshot["incident_brief"]["detail"]
                comparison = group.get("comparison")
                if condition != "peer-conflict" and room.queue:
                    expected_status = "additional" if condition in ("peer-scope", "peer-depth") else "unobserved"
                    assert comparison and comparison["status"] == expected_status, comparison
                    if condition in ("peer-scope", "peer-depth"):
                        assert comparison["distinct"] == 1
                        assert set(comparison["evidence"]) <= set(snapshot["incident_brief"]["evidence"])
                    result["comparison_status"] = comparison["status"]
                    assert comparison["summary"] in html and comparison["summary"] in text
                    result["measured_comparison"] = comparison["owner"]
                    if condition == "peer-depth":
                        checks = comparison["timing"]
                        assert checks and len(checks) <= 2
                        for row in checks:
                            assert row["summary"] in text and row["summary"] in html
                            assert set(comparison["evidence"]) < set(row["evidence"])
                        result["followup"] = [dict(result=row["result"], peer=row.get("peer"),
                                                   citations=len(row["evidence"]), revision=row.get("revision", False))
                                              for row in checks]
                else:
                    assert not comparison
                steps = group["steps"]
                assert [s["category"] for s in steps] == (
                    ["process", "network", "authentication", "file"] if condition != "peer-conflict" else [])
                for output in (html, text):
                    assert "Cross-host activity" in output and group["summary"] in output
                    assert not any(k in output for k in keys)
                    for step in steps:
                        assert f'{step["time"]} · {step["side"]} · {step["category"]}' in output
                result["endpoint_decisions"] = [
                    dict(check=d["peer_check"], lead=d["lead"]) for d in room.decisions.values()
                    if d.get("peer_check")]
                result["endpoint_state"] = group["state"]
                result["cited_views"] = len(group["evidence"])
                opinion = None
            else:
                delivery, = snapshot["deliveries"]
                prefix = delivery.get("preceding_activity", [])
                result["preceding_steps"] = len(prefix)
                if prefix:
                    assert delivery["state"] == "disputed" and "operation_link" not in delivery
                    assert all(set(step["evidence"]) <= refs for step in prefix)
                    assert "The transfer remains disputed." in text
                assert delivery["authority"] == permission
                steps = (delivery.get("operation_link") or {}).get("timeline", [])
                assert len(steps) == (0 if condition in {"disputed", "urgent-dispute"} else 6)
                if condition == "urgent-dispute":
                    brief = snapshot["incident_brief"]
                    assert delivery["state"] == "disputed"
                    assert {"sender", "receiver"} <= delivery["sides"].keys()
                    assert set(delivery["evidence"]) <= set(brief["evidence"])
                    urgent = [q for q in snapshot["priorities"] if q["state"] == "prompt_review"]
                    assert urgent and all(set(q["evidence"]) <= set(brief["evidence"]) for q in urgent)
                    for output in (html, text):
                        assert "Reconcile sources" in output
                        assert "disputed records do not establish delivery" in output
                    result.update(disputed=True, cited_sources=len(brief["evidence"]))
                opinion = delivery.get("recommendation")
                if room.queue:
                    assert opinion == recommendation
                for output in (text, html):
                    for step in steps:
                        assert step["description"] in output, step["description"]
                    if room.queue:
                        assert "Local model recommendation · " in output
            if anonymous:
                group, = [g for g in snapshot["incident_brief"]["sequences"] if g.get("inferred")]
                assert group["mapping_check"] == "partial" and group["state"] == "provisional"
                assert len(group["evidence"]) == 2 and not group.get("outcome_checks")
                expected = [(r[3], "authentication" if r[4] == "Logon" else r[4].lower(), r[5].lower()) for r in rows]
                assert [(s["time"], s["category"], s["outcome"]) for s in group["steps"]] == expected
                for output in (html, text):
                    assert "Inferred columns" in output and not any(k in output for k in keys)
                    for stamp, category, outcome in expected:
                        assert f"{stamp} · {category} ({outcome})" in output
                result.update(provisional_steps=expected, mapping=group["mapping_check"])
            result.update(action=snapshot["incident_brief"]["action"], steps=len(steps), opinion=opinion)
            print(json.dumps(result), file=sys.stderr)
            state["trial"] = dict(result, report=text, case=str(case), run=room.run_id, digest=sha256(text.encode()).hexdigest())
    finally:
        room.close()
        if reviewer:
            reviewer.terminate()
            reviewer.wait()
    return state
