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


WINDOWS = (60, 300, 900)
BANDS = ("0–60", "60–300", "300–900")


def revision_options(menu, plan, band):
    validate_menu(menu)
    validate_plan(menu, plan)
    if band not in BANDS:
        raise ValueError("Invalid separation band")
    seconds = WINDOWS[BANDS.index(band)]
    options = []
    if seconds > plan["seconds"]:
        options.append(dict(plan, seconds=seconds))
    options.append(
        dict(plan, earlier=plan["later"], later=plan["earlier"], seconds=seconds)
    )
    return options


def validate_revision(menu, plan, band, revised):
    validate_plan(menu, revised)
    if revised not in revision_options(menu, plan, band):
        raise ValueError("Unrelated or repeated timing test")
    return revised


def revise(model, menu, plan, band, check):
    # The observed direction, exact times, labels and outcomes stay local.
    options = revision_options(menu, plan, band)

    def describe(p):
        return f'{menu[p["earlier"]][0]} before {menu[p["later"]][0]} within {p["seconds"]} seconds'

    choices = [describe(p) for p in options] + ["leave unresolved"]
    prompt = (
        "Choose one zero-based index for a follow-up timing test. The evidence did not support "
        + describe(plan)
        + ". The closest comparable events in either direction fall in the "
        + band
        + " second band (lower bound excluded). If the original window was too short, consider a wider interval. Otherwise challenge the order. The test cannot establish causality. Options: "
        + "; ".join(f"{i}: {value}" for i, value in enumerate(choices))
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
    if len(result.stdout) > 32:
        raise ValueError("Oversized revision choice")
    choice = json.loads(result.stdout)
    if type(choice) is not int or not 0 <= choice < len(choices):
        raise ValueError("Invalid timing revision")
    return options[choice] if choice < len(options) else "unresolved"


def streams(samples):
    from gabriel.identity.browser_sequences import activities, references

    records = references(samples)
    groups = defaultdict(list)
    for sample in samples:
        for event in activities(sample, records):
            if "span_id" in event["subjects"]:
                # Respect explicit branches instead of assuming a linear session.
                continue
            subjects = event["subjects"]
            field = next((f for f in ("trace_id", "logon_id") if f in subjects), None)
            if not field:
                continue
            key = sha256(
                (event["entity"] + "|" + field + "|" + subjects[field]).encode()
            ).hexdigest()
            groups[key].append((sample["tab"], sample["evidence"], event))
    for key, rows in groups.items():
        if any(e.get("differs") for _, _, e in rows):
            continue
        if len({r[0] for r in rows}) == 1 and any(
            "account" not in e["subjects"] for _, _, e in rows
        ):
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


def validate_forensic(packet):
    if (
        type(packet) is not dict
        or set(packet) != {"events", "band", "binding"}
        or packet["band"] not in BANDS
        or packet["binding"] not in FIELDS
        or packet["events"] not in (["A", "B"], ["B", "A"])
    ):
        raise ValueError("Invalid forensic review")
    return packet


def ask_forensic(root, packet, cancelled, timeout=15):
    """Single-use private specialist exchange. Stop can discard an in-flight answer."""
    from time import monotonic, sleep
    from uuid import uuid4
    from gabriel.identity.device_review import discard
    from gabriel.identity.hermes_dispatch import publish, read

    job = root / (uuid4().hex + ".forensic")
    reply = job.with_suffix(".advice")
    deadline = monotonic() + timeout
    try:
        if cancelled():
            return None
        publish(job, validate_forensic(packet))
        while not cancelled() and monotonic() < deadline:
            if reply.exists():
                answer = read(reply)
                if type(answer) is int and answer in range(4) and not cancelled():
                    return answer
                break
            sleep(0.05)
    except (ValueError, OSError):
        pass
    finally:
        discard(job)
    return None


def audit_options(test, rows, band):
    # Compute each direction independently. Interleaved events may support
    # both, in which case a single direction would erase an alternative.
    plan = test["plan"]
    a, b = sorted((plan["earlier"], plan["later"]))
    checks = []
    for first, last in ((a, b), (b, a)):
        candidate = dict(plan, earlier=first, later=last, seconds=WINDOWS[-1])
        result = measure(dict(test, plan=candidate), rows)
        if result and result["result"] != "unsupported":
            checks.append(
                (int(first == b), dict(candidate, seconds=WINDOWS[BANDS.index(band)]))
            )
    return checks


def challenge(test, rows, band, forensic, cancelled):
    checks = audit_options(test, rows, band)
    if len(checks) != 1:
        test["peer"] = "ambiguous"
        return
    expected, proposal = checks[0]
    packet = dict(
        events=["B", "A"] if expected else ["A", "B"],
        binding=FIELDS[test["plan"]["binding"]],
        band=band,
    )
    answer = forensic(packet, cancelled)
    if cancelled():
        return
    if type(answer) is not int or answer not in range(4):
        test["peer"] = "unavailable"
    elif answer in (2, 3):
        test["peer"] = "clock" if answer == 2 else "sources"
    elif answer != expected:
        test["peer"] = "disagreed"
    else:
        test["revision"] = validate_revision(test["menu"], test["plan"], band, proposal)
        test.update(peer="verified", revision_band=band, followup="tested")


PEER_NOTES = {
    "verified": "Gabriel left the prediction open. Digital forensics proposed a separate check.",
    "clock": "Digital forensics requested a clock check.",
    "sources": "Digital forensics requested more records.",
    "ambiguous": "The records support competing orders. Verify session continuity.",
    "disagreed": "The specialist's order disagreed with the records. Check source clocks.",
    "unavailable": "No valid forensic review was returned.",
}


def design(samples, request, cancelled, forensic=None):
    latest = samples[-1]["evidence"]
    for key, menu, rows in streams(samples):
        if not any(ref == latest for _, ref, _ in rows):
            continue
        single = len({tab for tab, _, _ in rows}) == 1
        previous = [
            (s.get("routing") or {}).get("supervision", {}).get("timing_test")
            for s in samples
        ]
        used = set()
        for prior in previous:
            if (
                prior
                and prior["stream"] == key
                and prior.get("single_tab", False) == single
            ):
                choice = prior["plan"]
                used.add(
                    (
                        frozenset(
                            prior["menu"][choice[k]][0] for k in ("earlier", "later")
                        ),
                        choice["binding"],
                    )
                )
        # In a single console, two distinct categories can share a capture.
        # Once a second tab contributes, require a cross-tab comparison.
        indexes = {name: i for i, (name, _) in enumerate(menu)}
        sides = defaultdict(lambda: [set(), set()])
        for tab, ref, event in rows:
            for i, field in enumerate(FIELDS):
                if field not in event["subjects"] or event["category"] not in indexes:
                    continue
                if single:
                    sides[i, event["subjects"][field]][0].add(event["category"])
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
            test = dict(stream=key, menu=menu, plan=allowed(menu, pairs, plan))
            if single:
                test["single_tab"] = True
            measurement = measure(test, rows)
            if (
                measurement
                and measurement["result"] == "unsupported"
                and not cancelled()
            ):
                revised = request(
                    dict(revise=menu, original=plan, band=measurement["band"]),
                    cancelled,
                )
                if revised == "unresolved":
                    test["followup"] = "unresolved"
                    if forensic and not cancelled():
                        challenge(test, rows, measurement["band"], forensic, cancelled)
                elif revised is None:
                    test["followup"] = "unavailable"
                elif not cancelled():
                    test["followup"] = "tested"
                    test["revision"] = validate_revision(
                        menu, plan, measurement["band"], revised
                    )
                    test["revision_band"] = measurement["band"]
                    # Preserve both failed predictions. The peer gets only
                    # anonymous event order and an interval band.
                    if forensic and not cancelled():
                        second = dict(test, plan=revised)
                        result = measure(second, rows)
                        if result and result["result"] == "unsupported":
                            review = dict(
                                menu=menu, plan=revised, followup="unresolved"
                            )
                            if single:
                                review["single_tab"] = True
                            challenge(review, rows, result["band"], forensic, cancelled)
                            test["second_review"] = {
                                k: review[k]
                                for k in (
                                    "peer",
                                    "revision",
                                    "revision_band",
                                    "followup",
                                )
                                if k in review
                            }
            return None if cancelled() else test
        break


def measure(test, rows):
    menu = validate_menu(test["menu"])
    plan = validate_plan(menu, test["plan"])
    first, last = (menu[plan[k]][0] for k in ("earlier", "later"))
    field = FIELDS[plan["binding"]]
    window = plan["seconds"]
    single = test.get("single_tab") is True
    if single and len({tab for tab, _, _ in rows}) != 1:
        return None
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
    closest = float("inf")
    for events in grouped.values():
        if len({r[3] for r in events}) != 2 or (
            not single and len({r[1] for r in events}) < 2
        ):
            continue
        # Retain distinct outcomes so a retry cannot erase an earlier block.
        prior = {}
        recent = defaultdict(dict)
        for moment, tab, ref, category, outcome in sorted(events):
            refs.add(ref)
            other = last if category == first else first
            for source, start in recent[other].items():
                if (single or source != tab) and moment > start:
                    closest = min(closest, (moment - start).total_seconds())
            recent[category][tab] = moment
            if category == first:
                prior[tab, outcome] = moment, ref
                continue
            for (source, state), (start, evidence) in prior.items():
                if (single or tab != source) and 0 < (
                    moment - start
                ).total_seconds() <= window:
                    matches.update((ref, evidence))
                    interrupted |= any(
                        s in ("failure", "blocked") for s in (state, outcome)
                    )
    if not refs or closest > WINDOWS[-1]:
        return None
    state = "interrupted" if interrupted else "observed" if matches else "unsupported"
    unit = "second" if window == 1 else "seconds"
    summary = (
        f"Gabriel tested {first} before {last} within {window} {unit} on the same device and {field}. "
        + GUIDANCE[state]
    )
    provisional = any(e.get("inference") for _, _, e in rows)
    if provisional:
        summary += " Inferred columns require source verification."
    anchors = {ref for _, _, event in rows if event.get("anonymous_mapping")
               for ref in event["matched"]}
    if anchors:
        summary += (" Timing comes from one export. Labeled activity on another tab supports "
                    "the field mapping. Verify source independence.")
    elif single:
        summary += " One tab only. Verify with an independent source."
    return dict(
        result=state,
        band=next(b for b, limit in zip(BANDS, WINDOWS) if closest <= limit),
        summary=summary,
        evidence=sorted((matches or refs) | anchors),
        owner="telemetry_health"
        if provisional
        else {
            "observed": "identity_access",
            "interrupted": "threat_hunting",
            "unsupported": "dfir_evidence",
        }[state],
        state="check_scope",
    )


def replay(samples, *, covered=()):
    groups = {k: rows for k, _, rows in streams(samples)}
    seen = set()
    for sample in reversed(samples):
        if sample["evidence"] in covered:
            continue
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
                yield from reviewed(test, rows, result)


def reviewed(test, rows, result, *, second=False):
    if result["result"] != "unsupported" or not test.get("followup"):
        yield result
        return
    result["followup"] = test["followup"]
    peer = test.get("peer")
    if peer in PEER_NOTES:
        if peer == "verified":
            options = audit_options(test, rows, result["band"])
            if len(options) != 1 or options[0][1] != test.get("revision"):
                result.update(followup="unresolved", peer="withdrawn")
                result[
                    "summary"
                ] += " The evidence changed. Recheck the forensic comparison."
                yield result
                return
        result["peer"] = peer
        result["summary"] += " " + PEER_NOTES[peer]
    elif test["followup"] == "unresolved":
        result["summary"] += " Gabriel left this comparison open."
    elif test["followup"] == "unavailable":
        result["summary"] += " No valid follow-up was returned."
    yield result
    if not test.get("revision"):
        return
    plan = validate_revision(
        test["menu"], test["plan"], test["revision_band"], test["revision"]
    )
    alternative = measure(dict(test, plan=plan), rows)
    if not alternative:
        return
    alternative["revision"] = True
    if peer == "verified":
        alternative["reviewer"] = "dfir_evidence"
    alternative["summary"] = (
        "Follow-up after an unsupported prediction. " + alternative["summary"]
    )
    follow = test.get("second_review")
    if follow and not second and not peer:
        nested = dict(
            follow,
            plan=plan,
            menu=test["menu"],
            single_tab=test.get("single_tab", False),
        )
        yield from reviewed(nested, rows, alternative, second=True)
    else:
        yield alternative


def open_questions(checks):
    """Never send a superseded prediction back to the queue as another task."""
    return [check for check in checks if check.get("followup") != "tested"]
