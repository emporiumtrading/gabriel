"""Compare reported transfer records. Tabs do not prove independent provenance."""
from collections import defaultdict
from datetime import datetime, timedelta
import re

from gabriel.identity import browser_table_facts as tables

REQUIRED = set(
    "event_time host transfer_id object_id destination_id destination_scope record_type outcome bytes".split()
)
OUTCOMES = {
    "sender": {"sent", "blocked", "failed", "pending"},
    "receiver": {"received", "rejected"},
    "approval": {"approved", "denied", "unknown"},
}


def header(cells):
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
