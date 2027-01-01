"""Offline PostgreSQL restart exercise. No existing cluster, credentials or provider required."""
from datetime import datetime, timezone
import json
from contextlib import contextmanager
from threading import Event, Thread
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

import psycopg

from gabriel.identity import browser_review, console_orientation
from gabriel.identity.browser_navigation import BrowserNavigationService, DISCOVERED_PAGES
from gabriel.identity.evidence_store import EvidenceKeys, LocalEvidenceStore
from gabriel.identity.local_investigation import LocalRoom
from gabriel.identity.service import AccessDenied, migrate, provision_organization, MIGRATION_FILES
from testing.gabriel_browser.overlap_controls import overlap


@contextmanager
def local_model(room, model):
    if not model:
        yield
        return
    from gabriel.identity.hermes_dispatch import serve
    from testing.gabriel_browser.offline_case_loop import Device
    with TemporaryDirectory() as queue:
        stop = Event()
        room.queue = queue
        thread = Thread(target=serve, args=(Path(queue), Device(Path(model)), stop))
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()
            room.queue = None


@contextmanager
def session(service, token, room, name):
    task = service.create_browser_task(token, "Generated offline observation")
    context = dict(browser="chrome", extension_version="0.4.0", installation_id=str(uuid4()),
                   tab_id=1, document_id=str(uuid4()), page_url="https://desk.invalid/" + name,
                   account_label="Offline test")
    lease = service.issue_browser_lease(token, task["id"], room.case, context,
                                       share_observations=True, monitoring_approved=True, discovery_approved=True)
    service.connect_browser(lease.token, context)
    try:
        yield lease, context
    finally:
        service.disconnect_browser(lease.token)


def observe(service, token, room, lease, context, content, *, remember=False, options=False, sequence=1):
    payload = dict(schema_version=1, operation="browser.observe", request_id=str(uuid4()),
                   sequence=sequence, context=context, observed_at=datetime.now(timezone.utc).isoformat(),
                   visibility="partial", client_minimized=True, content=content)
    obs = service.observe_browser(token, lease.token, payload)
    survey = dict(title="Operations", headings=[], links=[], identification="page-reported, unverified",
                  coverage="partial; visible top-frame links only")
    if options:
        from gabriel.identity.local_investigation import MODULES
        choices = list(MODULES)
        secrets.SystemRandom().shuffle(choices)
        survey.update(links=["https://desk.invalid/docs/view-" + uuid4().hex[:8] for _ in choices],
                      link_roles=choices)
    return console_orientation.process(service, token, lease.token, context, obs["observation_id"],
                                       survey, room=room, remember=remember)


def capture(service, token, room, name, content, *, remember=False):
    with session(service, token, room, name) as (lease, context):
        return observe(service, token, room, lease, context, content, remember=remember)


def revisit(service, token, room, pages, download):
    with session(service, token, room, "events") as (lease, context):
        service.grant_navigation(token, lease.token, uuid4(), DISCOVERED_PAGES, [context["page_url"]])
        first = observe(service, token, room, lease, context, pages["events"], remember=True, options=True)
        assert room.report["incident_brief"]["action"] == "Verify operation authorization"
        check, = [q for q in room.report["event_questions"] if q.get("resumed_operation")]
        assert check["evidence"] == [room.samples[0]["evidence"]]
        assert "Verify operation authorization" in download(room.run_id)
        routes = first["candidate_roles"]
        assert len(routes) == 13
        ordered = [u for u in first["investigation_views"] if u in routes]
        hints = room.pending_routes(str(lease.id))
        if room.queue:
            assert first["supervision"]["prior"]
            target = (hints or ordered)[0]
            assert routes[target] == first["supervision"]["lead"] == "threat_hunting"
        else:
            target = next(url for url in ordered if routes[url] == "threat_hunting")
        room.authorize(str(lease.id), target)
        intent = service.prepare_navigation(token, lease.token, uuid4(), target)
        moved = dict(context, page_url=target, document_id=str(uuid4()))
        receipt = service.complete_navigation(token, lease.token, intent["id"], moved)
        assert receipt["current"] and not receipt["source_verified"]
        service.heartbeat_browser(lease.token, moved)
        second = observe(service, token, room, lease, moved, pages["policies"],
                         remember=True, options=True, sequence=2)
        if room.queue:
            assert second["supervision"]["lead"] == "dfir_evidence"
            assert any(q.get("model_action") == "verify" for q in room.report["event_questions"])
            print("Model selected threat hunting, then evidence review after the audit", file=sys.stderr)


def isolated_evaluation(service, token, state):
    case = service.create_case(token, "Isolated evaluation", purpose="performance_test")["id"]
    room = LocalRoom(case)
    try:
        for name, body in state["pages"].items():
            capture(service, token, room, name, body)
    finally:
        room.close()
    room = LocalRoom(case)
    try:
        with local_model(room, state.get("model")), session(service, token, room, "events") as (lease, context):
            result = observe(service, token, room, lease, context, state["pages"]["events"],
                             remember=True, options=True)
            assert not any(q.get("resumed_operation") for q in room.report["event_questions"])
            if room.queue:
                assert not result["supervision"]["prior"], "Performance test inherited earlier coverage gaps"
    finally:
        room.close()
    print("Performance test remained isolated despite memory request", file=sys.stderr)


def phase(root, state):
    import re
    if root.parent != Path("/tmp").resolve() or not re.fullmatch(r"gabriel-replay-[a-z0-9_]{8}", root.name):
        raise ValueError("Expected a temporary test cluster")
    if root.is_symlink() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise ValueError("Private socket directory required")
    # DSNs use only the ephemeral socket created by the parent.
    app = f"host={root} dbname=postgres user=gabriel_identity_app"
    owner = f"host={root} dbname=postgres user=trial_owner"
    if "org" not in state:
        with psycopg.connect(owner) as conn:
            conn.execute("CREATE ROLE gabriel_identity_app LOGIN")
        migrate(owner)
        org, _ = provision_organization(owner, "Offline trial", "owner", state["password"])
        state["org"] = str(org)
    else:
        migrate(owner)
    with psycopg.connect(owner) as conn:
        versions = conn.execute("SELECT count(*) FROM gabriel_identity.migrations").fetchone()[0]
        assert versions == len(MIGRATION_FILES)
        assert conn.execute("SHOW listen_addresses").fetchone()[0] == ""
    key = state["key_id"]
    store = LocalEvidenceStore(root / "objects", EvidenceKeys(key, {key: bytes.fromhex(state["key"])}, 1))
    service = BrowserNavigationService(app, store)
    token = service.login(state["org"], "owner", state["password"]).token
    if state.get("chromium"):
        from testing.gabriel_browser.extension_recovery import trial
        return trial(root, state, service, token)
    if state.get("model"):
        from testing.gabriel_browser.peer_memory import restart
        restart(service, token, state)
    pages = state["pages"]
    if "case" not in state:
        state["case"] = str(service.create_case(token, "Local recovery trial")["id"])
        room = LocalRoom(state["case"])
        try:
            for name, body in pages.items():
                capture(service, token, room, name, body)
            assert room.report["incident_brief"]["action"] == "Reconcile sources"
            state["run"] = room.run_id
            state["refs"] = [s["evidence"] for s in room.samples]
            assert len(state["refs"]) == 4
        finally:
            room.close()
        print(f"Recorded four observations after {versions} migrations", file=sys.stderr)
    elif "resolved" in state:
        case = state["case"]
        resolved = browser_review.history(service, token, case, state["resolved"], download=True)
        assert "Verify approval provenance" in resolved
        wrong = BrowserNavigationService(app, LocalEvidenceStore(
            root / "objects", EvidenceKeys(key, {key: secrets.token_bytes(32)}, 1)))
        try:
            browser_review.history(wrong, token, case, state["resolved"], download=True)
        except AccessDenied as exc:
            assert str(exc) == "browser_report_unavailable"
        else:
            raise AssertionError("Unverified evidence was exported")
        room = LocalRoom(case)
        try:
            capture(service, token, room, "events", pages["events"], remember=True)
            assert not any(q.get("resumed_operation") for q in room.report["event_questions"])
        finally:
            room.close()
        isolated_evaluation(service, token, state)
        print("Latest resolution survived second restart and wrong-key export was rejected", file=sys.stderr)
    else:
        case = state["case"]
        def download(run):
            return browser_review.history(service, token, case, run, download=True)
        original = download(state["run"])
        assert "Reconcile sources" in original and "Ordering withheld" in original
        other = str(service.create_case(token, "Unrelated local trial")["id"])
        unrelated = LocalRoom(other)
        try:
            capture(service, token, unrelated, "events", pages["events"], remember=True)
            assert not any(q.get("resumed_operation") for q in unrelated.report["event_questions"])
            try:
                browser_review.history(service, token, other, state["run"], download=True)
            except AccessDenied:
                pass
            else:
                raise AssertionError("Cross-case report access")
        finally:
            unrelated.close()
        print("Unrelated case received neither the question nor the report", file=sys.stderr)
        # Exercise an explicit opt-out without superseding the operation under review.
        opted_out = LocalRoom(case)
        try:
            with local_model(opted_out, state.get("model")), session(service, token, opted_out, "overview") as (lease, context):
                result = observe(service, token, opted_out, lease, context, "Overview",
                                 remember=False, options=True)
                assert not result.get("supervision", {}).get("prior")
        finally:
            opted_out.close()
        print("Explicit investigation memory opt-out passed", file=sys.stderr)
        room = LocalRoom(case)
        try:
            with local_model(room, state.get("model")):
                revisit(service, token, room, pages, download)
            fresh = download(room.run_id)
            assert "Verify approval provenance" in fresh and "Reconcile sources" not in fresh
            assert not any(ref in fresh for ref in state["refs"])
            assert download(state["run"]) == original
            assert not any(k in original or k in fresh for k in state["keys"])
            state["resolved"] = room.run_id
        finally:
            room.close()
        print("Reopened question, fresh approval and immutable original report passed", file=sys.stderr)
    return state


def exercise(model=None, chromium=None, reviewer=None, condition="denied", *, fixture=None, native_image=None, report_path=None):
    if not __debug__:
        raise RuntimeError("Assertions are required")
    pages, keys = overlap("conflict")
    state = dict(key_id="k_" + uuid4().hex, key=secrets.token_hex(32), password=secrets.token_urlsafe(24),
                 pages=pages, keys=keys, model=model, chromium=chromium, reviewer=reviewer, condition=condition, fixture=fixture, native_image=native_image)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "GABRIEL_"))}
    with TemporaryDirectory(prefix="gabriel-replay-", dir="/tmp") as tmp:
        root = Path(tmp).resolve()
        (root / "objects").mkdir(mode=0o700)
        data = root / "pg"
        def pg(*args):
            subprocess.run(args, check=True, env=env, stdout=subprocess.DEVNULL)
        pg("initdb", "-D", data, "-U", "trial_owner", "--auth-local=trust", "--auth-host=reject",
           "--encoding=UTF8", "--locale=C")
        with (data / "postgresql.conf").open("a") as settings:
            settings.write(f"\nlisten_addresses=''\nunix_socket_directories='{root}'\nunix_socket_permissions=0700\n")
        for _ in range(2 if chromium else 3):
            pg("pg_ctl", "-D", data, "-l", root / "server.log", "-w", "start")
            try:
                result = subprocess.run([sys.executable, "-B", "-m", "testing.gabriel_browser.postgres_recovery",
                                         "--phase", str(root)], env=env, input=json.dumps(state), text=True,
                                        stdout=subprocess.PIPE, check=True)
                state = json.loads(result.stdout)
            finally:
                pg("pg_ctl", "-D", data, "-m", "fast", "-w", "stop")
        if chromium:
            if fixture:
                if report_path:
                    with Path(report_path).open("x") as stream:
                        stream.write(state["trial"]["report"])
                return {k: v for k, v in state["trial"].items() if k not in ("case", "report")}
            print(state["trial"]["report"], end="")
            return
        assert state["resolved"] != state["run"]
        sealed = list((root / "objects").glob("*.gbe"))
        assert sealed and all(not any(key.encode() in file.read_bytes() for key in keys) for file in sealed)
        print(f"Checked {len(sealed)} encrypted objects for raw generated identifiers")
    print("PostgreSQL and application restart passed")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--phase":
        print(json.dumps(phase(Path(sys.argv[2]), json.load(sys.stdin))))
    else:
        import argparse
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--model", type=Path)
        parser.add_argument("--chromium", type=Path)
        parser.add_argument("--reviewer", type=Path)
        parser.add_argument("--condition", choices=("denied", "approved", "disputed", "anonymous", "peers", "peer-conflict", "peer-scope", "peer-depth"), default="denied")
        parser.add_argument("--compare-routes", action="store_true")
        args = parser.parse_args()
        if not args.chromium and (args.reviewer or args.condition != "denied"):
            parser.error("Browser trials require --chromium")
        model, chromium, reviewer = (str(path.resolve(strict=True)) if path else None
                                     for path in (args.model, args.chromium, args.reviewer))
        if args.compare_routes and args.condition == "anonymous":
            parser.error("Use a single isolated run for anonymous tables")
        if args.compare_routes:
            from hashlib import sha256
            from testing.gabriel_browser.nested_case_loop import site
            if not all((model, chromium, reviewer)):
                parser.error("Matched trials need --model, --chromium and --reviewer")
            fixture = site(args.condition if args.condition != "disputed" else "denied", args.condition == "disputed")
            encoded = json.dumps(fixture[0], sort_keys=True).encode()
            results = dict(condition=args.condition, pages_digest=sha256(encoded).hexdigest())
            for mode, supervisor, specialist in (("rules", None, None), ("supervisor", model, None),
                                                ("team", model, reviewer)):
                results[mode] = exercise(supervisor, chromium, specialist, args.condition, fixture=fixture)
                assert json.dumps(fixture[0], sort_keys=True).encode() == encoded
            print(json.dumps(results, sort_keys=True))
        else:
            exercise(model, chromium, reviewer, args.condition)
