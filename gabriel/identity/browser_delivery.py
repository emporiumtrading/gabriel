"""Compare reported transfer records. Tabs do not prove independent provenance."""
from collections import defaultdict
from datetime import datetime, timedelta
import re


REQUIRED = set(
    "event_time host transfer_id object_id destination_id destination_scope record_type outcome bytes".split()
)
OUTCOMES = {
    "sender": {"sent", "blocked", "failed", "pending"},
    "receiver": {"received", "rejected"},
    "approval": {"approved", "denied", "unknown"},
}


def header(cells):
    from gabriel.identity import browser_table_facts as tables

    names = [x.replace(" ", "_") for x in cells]
    names = [
        tables.EVENT_COLUMNS.get(x, x) if x != "origin_host" else "host" for x in names
    ]
    if len(names) == len(set(names)) and REQUIRED <= set(names) <= REQUIRED | {
        "account",
        "trace_id",
    }:
        return names


def parse(case, row, when):
    from gabriel.identity import browser_table_facts as tables

    role, state = row["record_type"], row["outcome"]
    if state not in OUTCOMES.get(role, ()) or row["destination_scope"] not in {
        "internal",
        "external",
        "unknown",
    }:
        raise ValueError("Unknown transfer semantics")
    if not re.fullmatch(r"0|[1-9][0-9]{0,17}", row["bytes"]):
        raise ValueError("Invalid byte count")
    size = int(row["bytes"])
    if (role == "approval" and size) or (state in {"sent", "received"} and not size):
        raise ValueError("Inconsistent size")
    for field in ("host", "object_id", "transfer_id", "destination_id"):
        if row[field].lower() in {
            "default",
            "system",
            "generic",
            "na",
            "masked",
            "unavailable",
            "anonymous",
        } or not row[field].strip("0-"):
            raise ValueError("Missing identifier")
    event = tables.event_row(
        case,
        dict(
            row,
            category="network",
            outcome={"blocked": "blocked", "failed": "failure"}.get(state, "observed"),
        ),
        when,
    )
    utc, host, subjects, _ = event
    record = dict(
        key=tables.alias(case, "transfer_id", row["transfer_id"]),
        binding=(
            tables.alias(case, "host", host),
            tables.alias(case, "object_id", row["object_id"]),
            tables.alias(case, "destination_id", row["destination_id"]),
            row["destination_scope"],
        ),
        subjects=subjects,
        role=role,
        state=state,
        size=size,
        time=utc,
    )
    return record, event


def assess(samples):
    groups = defaultdict(list)
    incomplete = []
    for sample in samples:
        if sample.get("transfer_gap"):
            incomplete.append(sample["evidence"])
        for row in sample.get("transfers", ()):
            groups[row["key"]].append(
                dict(row, tab=sample["tab"], ref=sample["evidence"])
            )
    evicted = any(s.get("transfer_evicted") for s in samples)
    results = [compare(rows, incomplete, evicted) for rows in groups.values()]
    if incomplete and not groups:
        results.append(
            dict(
                state="incomplete",
                authority="unknown",
                owner="telemetry_health",
                summary="Transfer records could not be validated. Check source coverage.",
                sides={},
                evidence=incomplete,
            )
        )
    return sorted(results, key=lambda x: rank(x))


def rank(item):
    if item["state"] == "reported_delivery" and item["authority"] == "denied":
        return 0
    return 1 if item["state"] in {"disputed", "incomplete"} else 2


def compare(rows, incomplete, evicted):
    sides = {}
    claims = {}
    tabs = defaultdict(set)
    subjects = defaultdict(set)
    disputed = len({r["binding"] for r in rows}) != 1
    for r in rows:
        role = r["role"]
        sides.setdefault(role, []).append(r["ref"])
        tabs[role].add(r["tab"])
        claim = (
            r["state"],
            datetime.fromisoformat(r["time"].replace("Z", "+00:00")),
            r["size"],
        )
        disputed |= claims.setdefault(role, claim) != claim
        for k, v in r["subjects"].items():
            subjects[k].add(v)
    disputed |= any(len(v) > 1 for v in subjects.values())
    missing = (None, None, None)
    send, start, size = claims.get("sender", missing)
    receive, end, total = claims.get("receiver", missing)
    approval, decision, _ = claims.get("approval", missing)
    scope = rows[0]["binding"][-1]
    if decision and start and decision > start:
        disputed = True
    matched = False
    if start and end:
        disputed |= end < start or (
            receive == "received" and (send != "sent" or size != total)
        )
        matched = (
            receive == "received"
            and end - start <= timedelta(minutes=15)
            and len(tabs["sender"] | tabs["receiver"]) > 1
        )
    authority = "unknown"
    if incomplete or evicted:
        state, owner, message = (
            "incomplete",
            "telemetry_health",
            "Transfer rows are incomplete. Check coverage before relying on a match.",
        )
    elif disputed:
        state, owner, message = (
            "disputed",
            "dfir_evidence",
            "Transfer records disagree. Reconcile identifiers, times, outcomes and byte counts.",
        )
    elif matched:
        authority = approval or "unknown"
        state = "reported_delivery"
        owner = "incident_scoping" if authority != "unknown" else "identity_access"
        message = f"Sender and recipient report matching delivery ({scope} scope). Reported authorization is {authority}. Verify provenance, permission and impact."
    elif send in {"blocked", "failed"} or receive == "rejected":
        state, owner, message = (
            "interrupted",
            "threat_hunting",
            "A block, failure or rejection was reported. Check for retries before assessing impact.",
        )
    else:
        state, owner, message = (
            "unconfirmed",
            "threat_hunting",
            "Delivery unconfirmed. Seek matching sender and recipient records from separate sources.",
        )
    return dict(
        state=state,
        authority=authority,
        owner=owner,
        summary=message,
        sides={k: list(dict.fromkeys(v)) for k, v in sides.items()},
        evidence=list(dict.fromkeys([r["ref"] for r in rows] + incomplete)),
    )


def questions(results):
    for item in results:
        yield dict(
            owner=item["owner"],
            state="prompt_review"
            if rank(item) == 0
            else "gap"
            if item["state"] == "incomplete"
            else "check_scope",
            summary=item["summary"],
            evidence=item["evidence"],
        )


# The model receives observations only. The policy check is recomputed on replay.
ACTIONS = {
    "escalate": "Prompt review of a delivery reported as denied",
    "scope": "Verify that reported approval covers this delivery",
    "authority": "Obtain the missing authorization decision",
    "retry": "Check for retries after a blocked or rejected transfer",
    "reconcile": "Reconcile conflicting transfer records",
}
FOLLOWUPS = {
    "escalate": (
        "response_remediation",
        "Review response readiness and dependencies before proposing containment.",
    ),
    "scope": (
        "incident_scoping",
        "Compare approved scope with affected objects and recipients.",
    ),
    "authority": (
        "identity_access",
        "Check the authorization audit trail for the actor and destination.",
    ),
    "retry": (
        "threat_hunting",
        "Look for separate attempts following the interruption.",
    ),
    "reconcile": (
        "dfir_evidence",
        "Compare original records and verify the conflicting observations.",
    ),
}
EXPECTED = {"denied": "escalate", "approved": "scope", "unknown": "authority"}


def observations(group, samples):
    if group["state"] not in {"reported_delivery", "interrupted", "disputed"}:
        return
    sides = group["sides"]
    if not {"sender", "receiver"} <= sides.keys():
        return
    # Do not mix multiple jobs on a shared page. Only review a unique binding.
    rows = [
        row
        for sample in samples
        if sample["evidence"] in group["evidence"]
        for row in sample.get("transfers", ())
    ]
    if len({row["key"] for row in rows}) != 1:
        return
    values = {}
    for role in OUTCOMES:
        claims = {row["state"] for row in rows if row["role"] == role}
        if len(claims) > 1:
            return
        values[role] = next(iter(claims), "unknown")
    if values["sender"] == "pending":
        return
    values["bytes"] = (
        "same"
        if len({r["size"] for r in rows if r["role"] != "approval"}) == 1
        else "different"
    )
    # Only submit disagreements the model can inspect from the minimized inputs.
    if group["state"] == "disputed" and not (
        values["receiver"] == "received"
        and (values["sender"] != "sent" or values["bytes"] == "different")
    ):
        return
    return values


def validate_observations(values):
    domains = dict(OUTCOMES, bytes={"same", "different"})
    if (
        type(values) is not dict
        or values.keys() != domains.keys()
        or any(
            type(values[k]) is not str or values[k] not in options
            for k, options in domains.items()
        )
    ):
        raise ValueError("Invalid transfer observations")
    return values


def propose(model, values, check):
    import json
    import subprocess

    validate_observations(values)

    def review(prompt, expected, options):
        check()
        reply = subprocess.run(
            [model],
            input=prompt + "\n",
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        check()
        if len(reply.stdout) > 512:
            raise ValueError("Oversized recommendation")
        result = json.loads(reply.stdout)
        if type(result) is not dict:
            raise ValueError("Missing review")
        choice = result.pop("recommendation", None)
        if (
            type(choice) is not str
            or choice not in options
            or result.keys() != expected.keys()
            or any(
                type(result[k]) is not type(v) or result[k] != v
                for k, v in expected.items()
            )
        ):
            raise ValueError("Unverified transfer reading")
        return choice

    sent = values["sender"] == "sent"
    equal = values["bytes"] == "same"
    receipt = values["receiver"]
    prompt = f"Receipt evidence review. Receiver: {receipt}. Sender reported sent: {str(sent).lower()}. Byte counts equal: {str(equal).lower()}."
    if not sent and receipt == "received":
        prompt += " No send was reported. A receipt without a send is contradictory."
    choice = review(
        prompt,
        dict(receipt=receipt, sent=sent, equal=equal),
        {"retry", "reconcile", "permission"},
    )
    if choice != "permission":
        return choice
    if not sent or not equal or receipt != "received":
        raise ValueError("Receipt does not support permission review")
    permission = values["approval"]
    return review(
        f"Permission evidence review. Authorization: {permission}.",
        dict(permission=permission),
        {"scope", "authority", "escalate"},
    )


def fingerprint(group, values):
    from hashlib import sha256
    import json

    return sha256(
        json.dumps([group["state"], group["sides"], values], sort_keys=True).encode()
    ).hexdigest()


def decide(groups, samples, ask, cancelled):
    for group in groups:
        if samples[-1]["evidence"] not in group["evidence"]:
            continue
        values = observations(group, samples)
        if not values:
            continue
        choice = ask(dict(disposition=values), cancelled)
        if type(choice) is str and choice in ACTIONS and not cancelled():
            return dict(binding=fingerprint(group, values), choice=choice)
        return


def replay(groups, samples):
    for group in groups:
        values = observations(group, samples)
        if not values:
            continue
        binding = fingerprint(group, values)
        for sample in reversed(samples):
            decision = (
                (sample.get("routing") or {})
                .get("supervision", {})
                .get("transfer_review")
            )
            if (
                not isinstance(decision, dict)
                or decision.get("binding") != binding
                or sample["evidence"] not in group["evidence"]
            ):
                continue
            choice = decision.get("choice")
            if type(choice) is not str or choice not in ACTIONS:
                continue
            expected = {"interrupted": "retry", "disputed": "reconcile"}.get(
                group["state"], EXPECTED[group["authority"]]
            )
            group["recommendation"] = choice
            group["agreement"] = choice == expected
            owner, question = FOLLOWUPS[choice if choice == expected else "reconcile"]
            group["followup_owner"] = owner
            group["summary"] += " Local model recommendation · " + ACTIONS[choice] + "."
            if choice != expected:
                group["summary"] += (
                    " Model disagreement. Analyst review required. Evidence check · "
                    + ACTIONS[expected]
                    + "."
                )
            group["summary"] += " " + question
            break
