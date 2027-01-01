"""Exercise both real local queues with a disposable case and generated tabs."""
import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
from unittest.mock import patch
from uuid import uuid4

from gabriel.identity import hermes_dispatch, device_review as device
from gabriel.identity.local_investigation import LocalRoom
from tooling.scripts.gabriel_workbench_team import running, ready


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


def review_case():
    room = LocalRoom(uuid4())
    texts = [
        "Telemetry missing\nHigh alert open\nFailed login: 18\nMFA disabled",
        "Policy drift detected\nHigh exposure: reachable\nResponse dependency check failed",
        "Restore check failed\nIndicator match valid until 2028-04-18T00:00:00Z",
        "Memory dump SHA256: "
        + "d" * 64
        + "\nBenign detection trial: expected miss, observed match",
        "High alert resolved\nEventCode\ncount\n4625\n18",
    ]
    ids = [record(room, i, "Host: SAMPLE-89\n" + text) for i, text in enumerate(texts)]
    return room, ids



def returned_question(reviews, team, stop):
    """Inject only a generated, linked follow-up into the actual challenge queue."""
    from gabriel.identity.role_lessons import SKILL_INPUTS
    sender, recipient = "detection_engineering", "telemetry_health"
    question = dict(sender=sender, recipient=recipient, step=device.options(sender)[1],
                    evidence=[str(uuid4())], returned=str(uuid4()),
                    checks=[SKILL_INPUTS[recipient][0]])
    sample = dict(evidence=question["returned"],
                  facts=[dict(type="coverage", data=dict(state="missing"))])
    queue = device.Challenges(reviews)
    before = team.completed.copy()
    try:
        queue.submit([question], [sample])
        deadline = monotonic()+120
        while queue.pending and not stop.is_set() and monotonic()<deadline:
            queue.collect(len(device.CHALLENGES))
            sleep(.1)
        decisions = list(queue.decisions([question]))
        if len(decisions) != 1:
            raise RuntimeError("Missing native follow-up")
        result = decisions[0]
        disputed = result["first"] != result["second"]
        expected = {sender:1,recipient:1}
        if disputed:
            expected["supervisor"] = 1
        if team.completed-before != expected or len(queue.snapshot([question])) != 1:
            raise RuntimeError("Unverified participants")
        queue.submit([],[])
        if queue.debates:
            raise RuntimeError("Stale follow-up")
        return dict(disputed=disputed, participants=expected, check=result["choice"])
    finally:
        queue.cancel()


def check(image, model, reviewer):
    stop = Event()
    with TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        priority, reviews = root/"priority", root/"reviews"
        for directory in priority, reviews:
            directory.mkdir(mode=0o700)
        with (running(image, model, reviewer, priority, reviews, stop) as team,
              ready(root), patch.dict(os.environ, GABRIEL_DEVICE_QUEUE=str(reviews),
                                      GABRIEL_HERMES_QUEUE=str(priority))):
            from gabriel.identity.specialist_contracts import ROLES
            packet = dict(options=list(ROLES[1:3]), last=[ROLES[0]], prior=[], gaps=[], conflict=False)
            lead = hermes_dispatch.request(priority, packet, stop.is_set)
            if lead not in packet["options"]:
                raise RuntimeError("No supervisor decision")
            followup = returned_question(reviews,team,stop)
            team.completed.clear()
            room, ids = review_case()
            try:
                deadline = monotonic()+125
                while True:
                    snapshot = room.read(room.case, ids)["device_reviews"]
                    if not snapshot["pending"] or monotonic()>deadline or stop.is_set():
                        break
                    sleep(0.25)
                verified = {role for role, row in snapshot["results"].items()
                            if row["state"] == "ready" and row["step"] in device.options(role)
                            and row["evidence"] and set(row["evidence"]) <= set(ids)
                            and team.completed[role]}
                if verified != device.ROLES:
                    raise RuntimeError(f"Unverified roles {device.ROLES-verified}, receipts {team.completed}")
                return dict(generated_tabs=len(ids), supervisor=lead, verified=sorted(verified), followup=followup)
            finally:
                room.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--reviewer", required=True, type=Path)
    print(json.dumps(check(**vars(parser.parse_args())), indent=2))
