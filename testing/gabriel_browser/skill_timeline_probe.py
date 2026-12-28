"""Offline paired evidence controls using real catalog outputs and fresh identities."""
import json
from uuid import uuid4

from gabriel.identity import catalog_telemetry_triage as cat
from gabriel.identity import hermes_dispatch as routing, specialist_followups as follow


def pair(name):
    subject = str(uuid4())
    if name in cat.TELEMETRY_SKILLS:
        kind = "telemetry_metric"
        old = dict(check=name, unit=cat.TELEMETRY_SKILLS[name].unit, state="degraded",
                   expected=100, observed=170, tolerance=5, window_seconds=300,
                   source_kind="endpoint", authorized="unknown")
        new = dict(old, state="healthy", observed=100)
    else:
        kind = "triage_signal"
        old = dict(check=name, severity="high", state="open", confidence="unknown",
                   count=3, baseline_count=1, linked="unknown", authorized="unknown")
        new = dict(old, state="resolved")
    samples = []
    for hour, data in enumerate((old, new), 12):
        ref = str(uuid4())
        fact = dict(id=str(uuid4()), type=kind, evidence_id=ref, evidence_digest="a"*64,
                    entity_id=subject, event_time=f"2026-11-15T{hour}:00:00Z", data=data)
        samples.append(dict(tab="one", evidence=ref, table_kinds={kind},
                            table_stats=dict(accepted=1), facts=[fact]))
    return samples


def evaluate(name, samples, case_id=None):
    result = cat.evaluate(name, dict(case_id=case_id or str(uuid4()), as_of="2026-11-16T00:00:00Z",
                                     facts=[s["facts"][0] for s in samples]))
    owner = routing.catalog_checks()[name]
    check = dict(executed=True, name=name, evidence=[s["evidence"] for s in samples],
                 metrics=routing.routing_metrics(result))
    return {owner: dict(additional_skills=[check])}


def transitions(samples, roles):
    return [q for q in follow.open_checks(samples, roles) if q["signal"].startswith("check_")]


def controls():
    owners = set()
    for name in [*cat.TELEMETRY_SKILLS, *cat.ALERT_SKILLS]:
        first, last = samples = pair(name)
        roles = evaluate(name, samples)
        owners.update(roles)
        metric = name in cat.TELEMETRY_SKILLS
        expected = "check_backfill" if metric else "check_disposition"
        question, = transitions(samples[::-1], roles)
        assert question["signal"] == expected
        assert question["evidence"] == [s["evidence"] for s in samples]
        split = evaluate(name, [first])
        runs = split[question["owner"]]["additional_skills"]
        assert not transitions(samples, split)
        runs.extend(evaluate(name, [last])[question["owner"]]["additional_skills"])
        assert transitions(samples, split) == [question]
        assert not transitions([last], roles)
        assert not transitions([first, dict(last, tab="other")], roles)
        for flag in ("provisional", "skipped"):
            assert not transitions([first, dict(last, table_stats={"accepted": 1, flag: 1})], roles)
        fact = last["facts"][0]

        def changed(**fields):
            return [first, dict(last, facts=[dict(fact, **fields)])]

        assert not transitions(changed(entity_id=str(uuid4())), roles)
        assert not transitions(changed(evidence_id=str(uuid4())), roles)
        field = "expected" if metric else "baseline_count"
        assert not transitions(changed(data={**fact["data"], field: 2}), roles)
        if metric:
            assert not transitions(changed(event_time="2026-11-15T12:04:59Z"), roles)
        else:
            assert not transitions(changed(data=dict(fact["data"], state="suppressed")), roles)
        same = changed(event_time="2026-11-15T13:00:00+01:00")
        conflict, = transitions(same, roles)
        assert conflict["signal"] == "check_measurement_conflict"
        relapse = pair(name)[0]
        relapse["facts"][0].update(entity_id=fact["entity_id"], event_time="2026-11-15T14:00:00Z")
        extended = samples + [relapse]
        assert not transitions(extended, evaluate(name, extended))
        next(iter(roles.values()))["additional_skills"][0]["executed"] = False
        assert not transitions(samples, roles)
    return dict(metrics=len(cat.TELEMETRY_SKILLS), alerts=len(cat.ALERT_SKILLS), owners=sorted(owners))


if __name__ == "__main__":
    print(json.dumps(controls()))
