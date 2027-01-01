"""Drive the real local room from generated menus. No browser, DB, providers or answer key in inference."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import SystemRandom
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from gabriel.identity import browser_review, hermes_dispatch, operation_review
from gabriel.identity.local_investigation import LocalRoom, has_review, module_role
from gabriel.identity.investigation_report import build, urgent_concerns
from html import escape


class Device:
    """Use the Mac model directly without the Docker Hermes transport."""
    def __init__(self, model):
        self.model = model
        self.count = 0

    def choose(self, options, summary, check):
        check()
        assert (all(x.startswith("delegate ") for x in options)
                or options == list(operation_review.ACTIONS.values()))
        prompt = ("You are Gabriel, the defensive blue team lead. Coordinate 13 specialists. "
                  "Use only offered checks supported by evidence. Test alternative explanations and flag gaps. "
                  "Recent priorities: . " + summary + " Options: "
                  + "; ".join(f"{i}: {x.replace('_', ' ')}" for i, x in enumerate(options)))
        assert len(prompt.encode()) <= 5000
        result = subprocess.run([self.model], input=prompt+"\n", text=True, capture_output=True,
                                timeout=45, check=True).stdout.strip()
        check()
        if summary.startswith("Investigation brief."):
            brief = json.loads(result)
            assert set(brief) == {"index", "hypothesis", "alternative", "test"}
            choice = brief.pop("index")
            assert type(choice) is int
            assert all(type(v) is str and v.strip() and len(v) <= 500 and v.isprintable() for v in brief.values())
            result = str(choice)
        assert result in {str(i) for i in range(len(options))}
        self.count += 1
        return int(result)


def generate(permission, mismatch):
    rng = SystemRandom()
    machine, user, trace, job, batch, asset, target = (uuid4().hex for _ in range(7))
    size = rng.randint(5000, 500000)
    start = rng.randint(1, 44)

    def at(offset):
        return f"2026-11-07T08:{start+offset:02}:00Z"

    def transfer(offset, kind, result, total):
        return ("\t\tTimeGenerated\tOrigin host\tTransfer ID\tObject ID\tDestination ID"
                "\tDestination scope\tRecord type\tResult\tBytes\tAccountName\n\t"
                + "\t".join([at(offset), machine, batch, asset, target, "external", kind, result, str(total), user]))

    head = "\t\tTimeGenerated\tComputer\tAccountName\tEvent Type\tResult\tTrace ID"
    def event(offset, kind):
        return f"\t{at(offset)}\t{machine}\t{user}\t{kind}\tSuccess\t{trace}"

    network = head + "\tOperation ID\n" + event(4, "Network") + "\t" + job
    audit = network.replace("\n", "\tAuthorized\n") + "\tYes"
    sent = transfer(4, "sender", "sent", size).replace("\n", "\tOperation ID\tTrace ID\n")
    history = [event(1, "Logon"), event(2, "Process"), event(3, "File")]
    rng.shuffle(history)
    inventory = {
        "hunting": "\n".join([head, *history]),
        "events": network,
        "audit": audit,
        "incidents": sent + "\t" + job + "\t" + trace,
        "evidence": transfer(6, "receiver", "received", size + int(mismatch)),
        "policies": transfer(0, "approval", permission, 0),
        "alerts": "Medium alert resolved",
        "monitoring": "Telemetry missing",
        "threats": "Indicator match valid until 2028-04-18T00:00:00Z",
        "detections": "Benign detection trial: expected miss, observed miss",
        "assets": "Medium exposure: reachable",
        "backups": "Restore check failed",
        "dependencies": "Response dependency check failed",
        "endpoints": "Memory dump SHA256: " + sha256(machine.encode()).hexdigest(),
        "cloud": "Policy drift detected",
        "logs": "\t\tHost\tIdentity event\tAuthorized\n\t" + machine + "\tPrivilege grant\tYes",
    }
    tabs = [{}, {}]
    for i, key in enumerate(rng.sample(list(inventory), len(inventory))):
        tab = {"incidents": 0, "evidence": 1}.get(key, i % 2)
        tabs[tab][f"https://desk-{tab}.invalid/{key}"] = inventory[key]
    return tabs, (machine, user, trace, job, batch, asset, target)


def investigate(tabs, queue):
    room = LocalRoom(uuid4())
    room.queue = queue
    trail = []
    current = [f"https://desk-{i}.invalid/overview" for i in range(len(tabs))]
    try:
        while any(current):
            for i, pages in enumerate(tabs):
                if not (url := current[i]):
                    continue
                # Only the selected page is disclosed. Choices come from LocalRoom.record.
                content = pages.pop(url) if url in pages else "Overview"
                args = dict(lease=str(i), evidence=str(uuid4()), content=content,
                            digest=sha256(content.encode()).hexdigest(), when="2026-11-08T12:00:00Z",
                            survey=dict(title="Operations", headings=[]),
                            orientation=dict(source_url=url, reported_page_candidates=[],
                                             read_only_candidates=list(pages), read_only_candidate_count=len(pages)))
                plan = room.plan(room.case, [], **args)
                args["orientation"]["supervision"] = plan
                ordered = room.record(room.case, **args)
                current[i] = next((dest for dest in ordered if dest in pages), None)
                trail.append(dict(tab=i, page=url.split("/")[-1], lead=plan.get("lead"),
                                  next_role=module_role(current[i]) if current[i] else None))
        report = room.report
        text = build(room.run_id, room.samples, report, len(trail))
        html = browser_review.render("/case", report, len(trail))
        concerns = urgent_concerns(report)
        for (role, statement), refs in concerns.items():
            assert statement in text and escape(statement) in html
            assert escape(report["roles"][role]["challenge"]) in html
            assert refs and all(f"/evidence/{ref}" in html for ref in refs)
        delivery, = report["deliveries"]
        return dict(urgent_roles=sorted({role for role, _ in concerns}), action=report["incident_brief"]["action"], state=delivery["state"],
                    authority=delivery["authority"], model=delivery.get("recommendation"),
                    steps=len(delivery.get("operation_link", {}).get("timeline", [])),
                    reviewed=sorted(role for role, rec in report["roles"].items() if has_review(rec)),
                    skipped=sum(map(len, tabs)), exchanges=len(report["exchanges"]), trail=trail,
                    attack_status=report["attack_status"]), text, html
    finally:
        room.close()


def run(queue, destination, trace=None):
    cases = [("denied", False), ("approved", False), ("denied", True)]
    SystemRandom().shuffle(cases)
    for number, (permission, mismatch) in enumerate(cases):
        tabs, secrets = generate(permission, mismatch)
        start = len(trace) if trace is not None else 0
        result, text, html = investigate(tabs, queue)
        if trace is not None:
            decisions = trace[start:]
            if not decisions:
                raise RuntimeError("No verified Hermes decisions")
            result["native_turns"] = len(decisions)
            if destination:
                # Only allowlisted options, no prompts or free-form model text.
                receipt = [dict(options=m["options"], selected=m["selected"]) for m in decisions]
                with (destination / f"case-{number}-actions.json").open("x") as out:
                    json.dump(receipt,out,indent=2)
        assert not any(key in text or key in html for key in secrets)
        if destination:
            (destination / f"case-{number}.txt").write_text(
                "SYNTHETIC EXERCISE · Generated views and simulated capture receipts.\n"
                "No live environment or database verification.\n\n" + text)
        expected = "Reconcile sources" if mismatch else "Prompt review" if permission == "denied" else "Verify approved scope"
        print(json.dumps(dict(case=number, expected=expected, **result)), flush=True)
        assert result["action"] == expected and result["attack_status"] == "unknown"
        assert set(result["reviewed"]) == hermes_dispatch.ROLES
        assert not result["skipped"] and len(result["trail"]) == 18
        assert result["steps"] == (0 if mismatch else 6)
        assert result["authority"] == ("unknown" if mismatch else permission)
        assert result["state"] == ("disputed" if mismatch else "reported_delivery")
        if queue:
            assert result["model"] == ("reconcile" if mismatch else "escalate" if permission == "denied" else "scope")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path)
    parser.add_argument("--reports", type=Path)
    parser.add_argument("--image", help="Pinned local Hermes image ID. Requires --model.")
    args = parser.parse_args()
    if args.image and not args.model:
        parser.error("The Hermes supervisor requires an on-device model.")
    if args.reports:
        args.reports.mkdir(mode=0o700)
    if not args.model:
        run(None, args.reports)
    else:
        from contextlib import ExitStack
        with TemporaryDirectory() as queue, ExitStack() as stack:
            stop = Event()
            if args.image:
                from tooling.scripts.gabriel_local_supervisor import Supervisor
                device = stack.enter_context(Supervisor(
                    args.image, args.model, Path(queue)/"memory", uuid4().hex,
                    ["https://desk-0.invalid", "https://desk-1.invalid"], blind=True))
            else:
                device = Device(args.model.resolve(strict=True))
            worker = Thread(target=hermes_dispatch.serve, args=(Path(queue), device, stop))
            worker.start()
            try:
                run(queue, args.reports, device.log if args.image else None)
                print(json.dumps(dict(native_turns=len(device.log)) if args.image
                                 else dict(device_choices=device.count)))
            finally:
                stop.set()
                worker.join()
