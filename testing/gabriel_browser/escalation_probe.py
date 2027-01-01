"""Generated offline summaries and simulated receipts. No case or browser access."""
from hashlib import sha256
import json
from pathlib import Path
from random import SystemRandom
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from gabriel.identity import browser_sequences as sequence, catalog_intel_hunt as hunt
from testing.gabriel_browser.skill_timeline_probe import cat, evaluate, follow, pair, routing
from testing.gabriel_browser.skill_priority_mac import Probe


def alert(name, state, count, severity="critical"):
    row = pair(name)[0]
    row["facts"][0]["data"].update(state=state, count=count, severity=severity)
    return row


def assess(name, rows):
    roles = evaluate(name, rows)
    checks = follow.open_checks(rows, roles)
    priorities = list(sequence.specialist_priorities(checks))
    return sequence.brief([], priorities, []), checks


def controls():
    rng = SystemRandom()
    for name in cat.ALERT_SKILLS:
        positive = alert(name, "open", rng.randint(1, 100))
        uncertain = alert(name, "unknown", 1)
        empty = alert(name, "open", 0)
        routine = [alert(name, s, 4) for s in ("resolved", "suppressed", "benign")]
        routine.append(alert(name, "open", 2, "low"))
        assert assess(name, routine)[0] is None
        for question in (uncertain, empty):
            brief, _ = assess(name, routine + [question])
            assert brief["action"] == "Verify alert status" and brief["evidence"] == [question["evidence"]]
        rows = routine + [positive, uncertain, empty]
        rng.shuffle(rows)
        brief, checks = assess(name, rows)
        assert brief["action"] == "Prompt review" and brief["evidence"] == [positive["evidence"]]
        assert "unauthorized" not in brief["detail"]
        assert len(checks) == 2
        for check in checks:
            if check["signal"] == "reported_uncertain_severe_count":
                assert set(check["evidence"]) == {empty["evidence"], uncertain["evidence"]}
        for flag in ("provisional", "skipped"):
            altered = dict(positive, table_stats={"accepted": 1, flag: 1})
            assert assess(name, [altered])[0] is None
            partial = dict(routine[0], table_stats={"accepted": 1, flag: 1})
            assert assess(name, [positive, partial])[0]["evidence"] == [positive["evidence"]]
            assert assess(name, [altered, routine[0]])[0] is None
            assert not follow.open_checks([positive], evaluate(name, [positive, partial]))
    for limit in (8, 16, 32):
        rows = [dict(state="check_scope", evidence=[str(uuid4())]) for _ in range(limit * 3)]
        for index in (0, limit, len(rows)-1):
            rows[index]["state"] = "prompt_review"
        kept = sequence.with_urgent(iter(rows), limit)
        assert len(kept) == limit + 2
        assert sequence.brief([], kept, [])["evidence"] == [rows[i]["evidence"][0] for i in (0, limit, -1)]
    return dict(skills=len(cat.ALERT_SKILLS), overflow_limits=[8, 16, 32])


def observation(name, expired, case):
    ref = str(uuid4())
    data = dict(observation_id=str(uuid4()), behavior=hunt.HUNT_SKILLS[name], signal="execution",
                state="observed", baseline="unexpected", authorized="no", correlation_id=str(uuid4()),
                valid_until="2026-11-15T13:00:00Z" if expired else "2026-11-16T02:00:00Z")
    digest = sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    fact = dict(id=str(uuid4()), type="hunt_observation", evidence_id=ref, entity_id=str(uuid4()),
                evidence_digest=digest, event_time="2026-11-15T12:00:00Z", data=data)
    doc = dict(version="specialist-facts-v1", case_id=case, facts=[fact], as_of="2026-11-16T00:00:00Z")
    refs = [dict(kind="case_record", ref="case/"+case, record_id=case),
            dict(kind="evidence_metadata", ref="evidence/"+ref, record_id=ref, digest=digest,
                 content_integrity="verified")]
    result = hunt.evaluate(name, doc, verified_refs=refs)
    check = dict(name=name, executed=True, evidence=[ref], metrics=routing.routing_metrics(result))
    sample = dict(tab="one", evidence=ref, table_kinds={"hunt_observation"}, table_stats=dict(accepted=1), facts=[fact])
    return sample, {hunt.SKILLS[name]: dict(additional_skills=[check])}


def competition(*, crowded=False):
    rng = SystemRandom()
    for name, skill in zip(rng.sample(sorted(cat.ALERT_SKILLS), 5), rng.sample(sorted(hunt.HUNT_SKILLS), 5)):
        for state, count, expired in (("open", 1, False), ("unknown", 2, False), ("open", 0, False),
                                      ("unknown", 2, True)):
            row = alert(name, state, count)
            case_id = str(uuid4())
            source, roles = observation(skill, expired, case_id)
            roles.update(evaluate(name, [row], case_id))
            samples = [source, row]
            if crowded:
                metric = rng.choice(sorted(cat.TELEMETRY_SKILLS))
                telemetry = pair(metric)[0]
                samples.append(telemetry)
                roles.update(evaluate(metric, [telemetry], case_id))
                rng.shuffle(samples)
            checks = follow.open_checks(samples, roles)
            priorities = list(sequence.specialist_priorities(checks))
            brief = sequence.brief([], priorities, [])
            urgent = [source["evidence"]] if not expired else []
            if state == "open" and count:
                urgent.append(row["evidence"])
            assert brief["action"] == ("Prompt review" if urgent else "Verify alert status")
            assert set(brief["evidence"]) == set(urgent or [row["evidence"]])
            packet = dict(options=sorted(roles), prior=[], last=[], conflict=False, gaps=[])
            report = dict(sources=samples, specialist_followups=checks)
            assert follow.resume(packet, report, "one", row["evidence"])
            assert all(s["evidence"] not in json.dumps(packet) for s in samples)
            expected = "alert_triage" if expired or (state == "open" and count) else "threat_hunting"
            if crowded and expired:
                # An active telemetry outage versus an uncertain summary has no
                # predeclared winner here. Exclude it from this ranking exam.
                continue
            yield packet, dict(alert=name, hunt=skill, state=state, count=count, expired=expired,
                               expected=expected, roles=len(roles))


if __name__ == "__main__":
    trials = list(competition()) + list(competition(crowded=True))
    print(json.dumps(dict(**controls(), mixed=len(trials))), flush=True)
    if len(sys.argv) > 1:
        with TemporaryDirectory() as queue:
            stop = Event()
            worker = Thread(target=routing.serve, args=(Path(queue), Probe(Path(sys.argv[1]).resolve(strict=True)), stop))
            worker.start()
            try:
                for packet, case in trials:
                    lead, basis = routing.review_decision(queue, packet, stop.is_set)
                    print(json.dumps(dict(**case, lead=lead, basis=basis)), flush=True)
            finally:
                stop.set()
                worker.join()
