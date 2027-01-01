"""Generate shuffled parent trees and late counterevidence, without a live console."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from random import SystemRandom
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from gabriel.identity import browser_sequences, browser_traces, device_review, hermes_dispatch
from testing.gabriel_browser.skill_priority_mac import Probe


def fresh():
    return uuid4().hex


def generate(rng, seconds, local=False):
    trace, host, account = fresh(), fresh(), fresh()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=rng.randrange(100000))
    samples = []
    for i, offset in enumerate(seconds):
        subjects = dict(trace_id=trace, span_id=fresh(), account=account, program=fresh())
        if i:
            subjects["parent_span_id"] = samples[-1]["reported_events"][0]["subjects"]["span_id"]
        event = dict(entity=host if local or not i else fresh(), subjects=subjects,
                     time=(start + timedelta(seconds=offset)).isoformat().replace("+00:00", "Z"),
                     category="network" if i == len(seconds)-1 else rng.choice(["process", "file"]),
                     outcome="success")
        samples.append(dict(evidence=fresh(), reported_events=[event]))
    return samples


def controls(rounds=32):
    rng = SystemRandom()
    for _ in range(rounds):
        delay = rng.randint(901, 604800)
        for seconds, expected in [([0, 300, 900], "linked"), ([0, 300, 901], "extended"),
                                  ([0, delay, 2*delay], "extended"), ([0, 300, 299], "disputed")]:
            samples = generate(rng, seconds)
            shuffled = rng.sample(samples, len(samples))
            group, = browser_traces.assess(shuffled)
            assert group["state"] == expected
            if expected != "extended":
                assert bool(group["steps"]) == (expected == "linked")
                continue
            assert not group["steps"]
            network = {}
            labels = {kind: {} for kind in ("host", "account", "program")}
            rows = []
            for source in samples:
                event = source["reported_events"][0]
                rows.append((event, source["evidence"]))
                labels["host"][event["entity"]] = "Host"
                for kind in ("account", "program"):
                    labels[kind][event["subjects"][kind]] = kind
            browser_traces.reconstruct(rows, labels, [], network)
            assert not network
            assert [s["evidence"] for s in group["observations"]] == [[s["evidence"]] for s in samples]
            assert len(group["checks"]) == (2 if seconds[1] > 900 else 1)
            assert not any(value in json.dumps(group) for s in samples
                           for value in s["reported_events"][0]["subjects"].values())
            brief = browser_sequences.brief([], [], [], [group])
            assert brief["action"] == "Verify trace continuity"
            urgent = dict(state="prompt_review", evidence=[samples[1]["evidence"]])
            assert browser_sequences.brief([], [urgent], [], [group])["action"] == "Prompt review"
            report = dict(traces=[group])
            support = device_review.branch_support(report, "telemetry_health")
            assert device_review.CONTINUITY_CHECK in support
            packet = dict(role="telemetry_health", priority="review", basis="check_scope",
                          conflict=False, checks=list(support))
            assert device_review.valid(packet)
            assert not device_review.valid(dict(packet, role="incident_scoping"))
            assert browser_traces.assess(samples[1:])[0]["state"] == "incomplete"
            late = dict(evidence=fresh(), reported_events=[dict(samples[1]["reported_events"][0], outcome="blocked")])
            revised = browser_traces.assess(shuffled + [late])
            assert revised[0]["state"] == "disputed" and "observations" not in revised[0]
            assert not device_review.branch_support(dict(traces=revised), "telemetry_health")
        local = generate(rng, [0, 12, 24], local=True)
        local[2]["reported_events"][0]["subjects"]["account"] = fresh()
        group, = browser_traces.assess(local)
        assert group["state"] == "local" and not group["steps"]
        assert device_review.branch_support(dict(traces=[group]), "identity_access")
    return dict(rounds=rounds, generated_trees=rounds*5, late_conflicts=rounds*2)


def model_trials(queue, cancelled):
    rng = SystemRandom()
    for variant in ("extended", "extended", "disputed", "linked", "local", "incomplete",
                    "identity_change", "interrupted", "mixed_outcomes"):
        end = rng.randint(901, 604800) if variant == "extended" else rng.randint(101, 900)
        samples = generate(rng, [0, 100, 99 if variant == "disputed" else end], variant == "local")
        last = samples[-1]["reported_events"][0]
        if variant == "incomplete":
            samples.pop(0)
        if variant == "identity_change":
            last["subjects"]["account"] = fresh()
        if variant == "interrupted":
            last["outcome"] = "blocked"
        if variant == "mixed_outcomes":
            sibling = dict(last, outcome="blocked", subjects=dict(last["subjects"], span_id=fresh()))
            samples.append(dict(evidence=fresh(), reported_events=[sibling]))
        group, = browser_traces.assess(rng.sample(samples, len(samples)))
        assert group["state"] == variant
        options = rng.sample(sorted(hermes_dispatch.ROLES), 13)
        packet = dict(options=options, prior=[], gaps=[], last=[options[-1]],
                      conflict=group["state"] == "disputed", trace_state=group["state"])
        lead = hermes_dispatch.request(queue, packet, cancelled)
        print(json.dumps(dict(state=group["state"], expected=group["owner"], lead=lead, options=options)), flush=True)


if __name__ == "__main__":
    print(json.dumps(controls()), flush=True)
    if len(sys.argv) > 1:
        with TemporaryDirectory() as queue:
            stop = Event()
            worker = Thread(target=hermes_dispatch.serve, args=(Path(queue), Probe(Path(sys.argv[1]).resolve(strict=True)), stop))
            worker.start()
            try:
                model_trials(queue, stop.is_set)
            finally:
                stop.set()
                worker.join()
