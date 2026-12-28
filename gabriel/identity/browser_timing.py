"""Model-designed temporal hypotheses over retained, explicitly linked events."""
from collections import defaultdict
from datetime import datetime
from hashlib import sha256
import json
import subprocess

CATEGORIES = ("authentication", "process", "file", "network")
FIELDS = ("program", "account")
GUIDANCE = {
    "observed": "Timing fits the proposed sequence. Challenge it against authorized activity.",
    "interrupted": "An event in the proposed sequence failed or was blocked. Check for a different path.",
    "unsupported": "The proposed order or interval did not hold. Check clocks and alternative orderings.",
}


def validate_menu(menu):
    if type(menu) is not list or not 2 <= len(menu) <= len(CATEGORIES):
        raise ValueError("Invalid timing menu")
    seen = set()
    for entry in menu:
        if (
            type(entry) is not list
            or len(entry) != 2
            or entry[0] not in CATEGORIES
            or entry[0] in seen
            or type(entry[1]) is not list
            or not 1 <= len(entry[1]) <= 2
            or any(type(i) is not int or i not in (0, 1) for i in entry[1])
            or entry[1] != sorted(set(entry[1]))
        ):
            raise ValueError("Invalid timing category")
        seen.add(entry[0])
    return menu


def validate_plan(menu, plan):
    if (
        type(plan) is not dict
        or set(plan) != {"earlier", "later", "binding", "seconds"}
        or any(type(v) is not int for v in plan.values())
    ):
        raise ValueError("Invalid timing proposal")
    a, b = plan["earlier"], plan["later"]
    if not (
        0 <= a < len(menu)
        and 0 <= b < len(menu)
        and a != b
        and plan["binding"] in menu[a][1]
        and plan["binding"] in menu[b][1]
        and 1 <= plan["seconds"] <= 900
    ):
        raise ValueError("Unsupported timing proposal")
    return plan


def validate_pairs(menu, pairs):
    validate_menu(menu)
    if type(pairs) is not list or not 1 <= len(pairs) <= 12:
        raise ValueError("Invalid available relationships")
    for pair in pairs:
        if type(pair) is not list or len(pair) != 3:
            raise ValueError("Invalid comparison")
        a, b, f = pair
        validate_plan(menu, dict(earlier=a, later=b, binding=f, seconds=1))
        if a >= b:
            raise ValueError("Unordered pairs required")
    return pairs


def allowed(menu, pairs, plan):
    validate_plan(menu, plan)
    if sorted((plan["earlier"], plan["later"])) + [plan["binding"]] not in pairs:
        raise ValueError("Unavailable relationship")
    return plan


def propose(model, menu, pairs, check):
    # No outcome, observed order, identifier, timestamp or page text in the prompt.
    labels = "; ".join(
        f"{i} {category} bindings " + ",".join(map(str, fields))
        for i, (category, fields) in enumerate(validate_menu(menu))
    )
    prompt = (
        "Design local comparison. As a defensive lead, hypothesize which two distinct event categories occurred in sequence. Choose earlier and later category indexes, a common binding (0 program, 1 account) and a maximum gap of 1 to 900 seconds. Categories in arbitrary order: "
        + labels
        + ". Only these unordered pairs are available (category index, category index, binding index). Choose either direction: "
        + "; ".join(",".join(map(str, pair)) for pair in validate_pairs(menu, pairs))
    )
    check()
    result = subprocess.run(
        [model],
        input=prompt + "\n",
        text=True,
        capture_output=True,
        timeout=12,
        check=True,
    )
    check()
    if len(result.stdout) > 256:
        raise ValueError("Oversized timing proposal")
    return allowed(menu, pairs, json.loads(result.stdout))


def streams(samples):
    # Keep the strongest binding, exactly as in browser_sequences.
    groups = defaultdict(list)
    for sample in samples:
        for event in sample.get("reported_events", ()):
            subjects = event["subjects"]
            field = next((f for f in ("trace_id", "logon_id") if f in subjects), None)
            if not field:
                continue
            key = sha256(
                (event["entity"] + "|" + field + "|" + subjects[field]).encode()
            ).hexdigest()
            groups[key].append((sample["tab"], sample["evidence"], event))
    for key, rows in groups.items():
        if len({r[0] for r in rows}) < 2:
            continue
        labels = defaultdict(set)
        times = defaultdict(set)
        for _, _, event in rows:
            times[datetime.fromisoformat(event["time"].replace("Z", "+00:00"))].add(
                (event["category"], event["outcome"])
            )
            if event["category"] in CATEGORIES:
                labels[event["category"]].update(
                    i for i, f in enumerate(FIELDS) if f in event["subjects"]
                )
        if (
            len(
                {
                    e["subjects"]["account"]
                    for _, _, e in rows
                    if "account" in e["subjects"]
                }
            )
            > 1
            or any(len(states) > 1 for states in times.values())
            or (max(times) - min(times)).total_seconds() > 900
        ):
            continue
        menu = [[k, sorted(v)] for k, v in sorted(labels.items()) if v]
        if any(len([k for k, v in menu if field in v]) >= 2 for field in (0, 1)):
            yield key, menu, rows


def design(samples, request, cancelled):
    latest = samples[-1]["evidence"]
    for key, menu, rows in streams(samples):
        if not any(ref == latest for _, ref, _ in rows):
            continue
        previous = [
            (s.get("routing") or {}).get("supervision", {}).get("timing_test")
            for s in samples
        ]
        used = set()
        for prior in previous:
            if prior and prior["stream"] == key:
                choice = prior["plan"]
                used.add(
                    (
                        frozenset(
                            prior["menu"][choice[k]][0] for k in ("earlier", "later")
                        ),
                        choice["binding"],
                    )
                )
        # Supply availability, never the order, duration or outcomes. Require the
        # new capture to have a counterpart on a different approved tab.
        indexes = {name: i for i, (name, _) in enumerate(menu)}
        sides = defaultdict(lambda: [set(), set()])
        for tab, ref, event in rows:
            for i, field in enumerate(FIELDS):
                if field not in event["subjects"] or event["category"] not in indexes:
                    continue
                if ref == latest or tab != samples[-1]["tab"]:
                    sides[i, event["subjects"][field]][int(ref == latest)].add(
                        event["category"]
                    )
        pairs = sorted(
            {
                (*sorted([indexes[a], indexes[b]]), i)
                for (i, _), (old, new) in sides.items()
                for a in old
                for b in new
                if a != b and (frozenset((a, b)), i) not in used
            }
        )
        if not pairs:
            continue
        pairs = [list(pair) for pair in pairs]
        plan = request({"design": menu, "pairs": pairs}, cancelled)
        if plan and not cancelled():
            return dict(stream=key, menu=menu, plan=allowed(menu, pairs, plan))
        break


def measure(test, rows):
    menu = validate_menu(test["menu"])
    plan = validate_plan(menu, test["plan"])
    first, last = (menu[plan[k]][0] for k in ("earlier", "later"))
    field = FIELDS[plan["binding"]]
    window = plan["seconds"]
    grouped = defaultdict(list)
    for tab, ref, event in rows:
        label = event["subjects"].get(field)
        if label and event["category"] in (first, last):
            moment = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
            grouped[label].append(
                (moment, tab, ref, event["category"], event["outcome"])
            )
    refs = set()
    matches = set()
    interrupted = False
    for events in grouped.values():
        if len({r[3] for r in events}) != 2 or len({r[1] for r in events}) < 2:
            continue
        # Most recent preceding event per tab suffices to test the time window.
        prior = {}
        for moment, tab, ref, category, outcome in sorted(events):
            refs.add(ref)
            if category == first:
                prior[tab] = moment, ref, outcome
                continue
            for source, (start, evidence, state) in prior.items():
                if tab != source and 0 < (moment - start).total_seconds() <= window:
                    matches.update((ref, evidence))
                    interrupted |= any(
                        s in ("failure", "blocked") for s in (state, outcome)
                    )
    if not refs:
        return None
    state = "interrupted" if interrupted else "observed" if matches else "unsupported"
    summary = (
        f"Gabriel tested {first} before {last} within {window} seconds on the same device and {field}. "
        + GUIDANCE[state]
    )
    return dict(
        result=state,
        summary=summary,
        evidence=sorted(matches or refs),
        owner={
            "observed": "identity_access",
            "interrupted": "threat_hunting",
            "unsupported": "dfir_evidence",
        }[state],
        state="check_scope",
    )


def replay(samples):
    groups = {k: rows for k, _, rows in streams(samples)}
    seen = set()
    for sample in reversed(samples):
        test = (sample.get("routing") or {}).get("supervision", {}).get("timing_test")
        if not test:
            continue
        rows = groups.get(test["stream"], [])
        if not any(ref == sample["evidence"] for _, ref, _ in rows):
            continue
        if result := measure(test, rows):
            signature = test["stream"], result["summary"]
            if signature not in seen:
                seen.add(signature)
                yield result
