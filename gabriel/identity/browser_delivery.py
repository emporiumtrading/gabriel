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
        "operation_id",
        "request_id",
        "token_id",
        "token_subject_id",
    }:
        return names


VERIFY_FIELDS = {
    "network": {
        "operation_id": "networkOperation",
        "destination_id": "networkDestination",
    },
    "receipt": {"object_id": "receiptObject", "destination_id": "receiptDestination"},
    "authorization": {
        "request_id": "authorizationRequest",
        "destination_id": "authorizationDestination",
    },
}
VERIFY_KEYS = {
    "verification_source",
    "transfer_id",
    "trace_id",
    "host",
    "account",
    "event_time",
}


def verification_header(cells):
    from gabriel.identity.browser_table_facts import EVENT_COLUMNS

    names = [x.replace(" ", "_") for x in cells]
    names = [EVENT_COLUMNS.get(x, x) if x != "origin_host" else "host" for x in names]
    if "verification_source" in names:
        return names


def verification(case, row, when):
    from gabriel.identity import browser_table_facts as tables

    source = row["verification_source"]
    fields = set(row) - VERIFY_KEYS
    if (
        not VERIFY_KEYS <= set(row)
        or not fields
        or not fields <= VERIFY_FIELDS.get(source, {}).keys()
    ):
        raise ValueError("Unsupported verification fields")
    utc, host, subjects, _ = tables.event_row(
        case, dict(row, category="network", outcome="observed"), when
    )
    values = {}
    for field in fields:
        value = row[field]
        if value.lower() in {
            "masked",
            "unavailable",
            "anonymous",
            "default",
            "generic",
            "system",
            "na",
        } or not value.strip("0-"):
            raise ValueError("Missing field")
        values[field] = tables.alias(case, field, value)
    return dict(
        key=transfer_key(case, row),
        source=source,
        time=utc,
        host=tables.alias(case, "host", host),
        subjects=subjects,
        values=values,
    )


def verify_paths(groups, samples):
    """Compare supplementary records without promoting them to delivery or authorization evidence."""
    records = defaultdict(list)
    gaps = []
    for sample in samples:
        if sample.get("verification_gap") or sample.get("verification_evicted"):
            gaps.append(sample["evidence"])
        for row in sample.get("verifications", ()):
            records[row["key"]].append((sample["evidence"], row))
    if not records:
        return
    from gabriel.identity.device_inquiries import PATH_FIELDS

    for group in groups:
        if not group.get("trace_lead"):
            continue
        senders = [r for r in records_for(group, samples) if r["role"] == "sender"]
        if not senders:
            continue
        sender = senders[0]
        claims = defaultdict(list)
        for ref, row in records.get(sender["key"], ()):
            if ref in group["trace_lead"]["evidence"] or ref in group["evidence"]:
                continue
            if (
                row["host"] != sender["binding"][0]
                or row["subjects"] != sender["subjects"]
            ):
                continue
            delta = (
                datetime.fromisoformat(row["time"])
                - datetime.fromisoformat(sender["time"])
            ).total_seconds()
            source = row["source"]
            if not {
                "receipt": 0 <= delta <= 900,
                "authorization": -900 <= delta <= 0,
                "network": delta == 0,
            }[source]:
                continue
            for field, value in row["values"].items():
                expected = {s.get(field) for s in senders}
                if field in {"object_id", "destination_id"}:
                    expected = {sender["binding"][1 if field == "object_id" else 2]}
                if len(expected) != 1 or None in expected:
                    continue
                claims[VERIFY_FIELDS[source][field]].append(
                    (ref, value, value in expected)
                )
        for check, rows in sorted(claims.items()):
            owner, source, field = PATH_FIELDS[check]
            if gaps:
                state, detail = (
                    "ambiguous",
                    "Comparison withheld because verification coverage is incomplete.",
                )
            elif len({value for _, value, _ in rows}) > 1:
                state, detail = (
                    "conflict",
                    "Returned values disagree. Reconcile the original records.",
                )
            elif rows[0][2]:
                state, detail = (
                    "field_match",
                    "The reported value matches the sender. Source independence remains unverified.",
                )
            else:
                state, detail = (
                    "conflict",
                    "The reported value differs from the sender. Verify scope and record provenance.",
                )
            refs = list(dict.fromkeys(ref for ref, _, _ in rows))
            group.setdefault("field_checks", []).append(
                dict(
                    comparison=check,
                    owner=owner,
                    state=state,
                    returned=refs,
                    summary=f"{source.removeprefix('independent ').capitalize()} {field}. {detail}",
                    evidence=list(
                        dict.fromkeys(group["sides"]["sender"] + refs + gaps)
                    ),
                )
            )


def transfer_key(case, row):
    from gabriel.identity import browser_table_facts as tables

    value = row["transfer_id"]
    if value.lower() in {
        "default",
        "system",
        "generic",
        "na",
        "masked",
        "unavailable",
        "anonymous",
    } or not value.strip("0-"):
        raise ValueError("Missing transfer identifier")
    return tables.alias(case, "transfer_id", value)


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
    for field in ("host", "object_id", "destination_id", "operation_id", "request_id"):
        if field not in row:
            continue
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
    # A shortened trace cannot identify a process. Keep the independent
    # transfer fields for contradiction checks, never as proof of delivery.
    short_trace = bool(re.fullmatch(r"[0-9a-fA-F]{8,16}", row.get("trace_id", "")))
    if short_trace:
        row = {k: v for k, v in row.items() if k not in {"trace_id", "operation_id", "request_id"}}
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
        key=transfer_key(case, row),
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
    if short_trace:
        record["unverified_trace"] = True
    if "token_id" in row or "token_subject_id" in row:
        if role != "sender" or not {"token_id", "token_subject_id"} <= row.keys():
            raise ValueError("Incomplete sender identity")
        for name in ("token_id", "token_subject_id"):
            if row[name].lower() in {
                "default",
                "generic",
                "system",
                "na",
                "masked",
                "unavailable",
                "anonymous",
            } or not row[name].strip("0-"):
                raise ValueError("Missing sender identity")
        record["token_key"] = (
            tables.alias(case, "entity", row["token_subject_id"]),
            tables.alias(case, "token_id", row["token_id"]),
        )
    for field in ("operation_id", "request_id"):
        if field in row:
            record[field] = tables.alias(case, field, row[field])
    return record, event


def assess(samples):
    groups = defaultdict(list)
    incomplete = []
    scoped = defaultdict(list)
    for sample in samples:
        if sample.get("transfer_gap"):
            incomplete.append(sample["evidence"])
        for key in sample.get("incomplete_transfers", ()):
            scoped[key].append(sample["evidence"])
        records = sample.get("transfers", ())
        shared = len({r["key"] for r in records}) > 1
        for ordinal, row in enumerate(records, 1):
            groups[row["key"]].append(
                dict(
                    row,
                    tab=sample["tab"],
                    ref=sample["evidence"],
                    position=ordinal if shared else None,
                )
            )
    evicted = any(s.get("transfer_evicted") for s in samples)
    results = []
    for number, (key, rows) in enumerate(groups.items(), 1):
        group = compare(
            rows, list(dict.fromkeys(incomplete + scoped.get(key, []))), evicted
        )
        # Local references count validated transfer records in capture order.
        # A shared evidence ID alone cannot identify a particular transfer.
        positions = defaultdict(list)
        for row in rows:
            if row["position"]:
                positions[row["ref"]].append(row["position"])
        if positions:
            group["positions"] = dict(positions)
            group["label"] = f"Transfer {number}"
            group["summary"] = group["label"] + " · " + group["summary"]
        results.append(group)
    # Failed rows with no valid counterpart still represent a coverage gap.
    unmatched = [
        ref for key, refs in scoped.items() if key not in groups for ref in refs
    ]
    if unmatched or (incomplete and not groups):
        results.append(
            dict(
                state="incomplete",
                authority="unknown",
                owner="telemetry_health",
                summary="Transfer records could not be validated. Check source coverage.",
                sides={},
                evidence=list(dict.fromkeys(incomplete + unmatched)),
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
    disputed |= len({r["token_key"] for r in rows if "token_key" in r}) > 1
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
    elif any(r.get("unverified_trace") for r in rows):
        state, owner, message = (
            "incomplete",
            "telemetry_health",
            "A shortened trace cannot link the transfer to a process. Verify the original records.",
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


def linked_questions(results):
    for item in results:
        operation = item.get("operation_link")
        if operation and operation["authorization"] == "denial_record":
            yield dict(owner="incident_scoping", state="prompt_review", outcome_change="delivery_scope",
                       summary="Verify the scope of the delivered object and the recipient after the unauthorized network operation.",
                       evidence=operation["evidence"])
        if linked := item.get("identity_link"):
            yield dict(
                owner=linked["owner"],
                state="prompt_review" if linked["state"] == "urgent" else "check_scope",
                summary=linked["summary"],
                evidence=linked["evidence"],
            )


def missing_record(group):
    """Ask for the missing side only. Never promote a disputed record to a match."""
    sides = group.get("sides", {})
    if group["state"] == "unconfirmed":
        if sides.get("sender") and not sides.get("receiver"):
            return "dfir_evidence", "Compare the original receipt with the dispatch record."
        if sides.get("receiver") and not sides.get("sender"):
            return "incident_scoping", "Find the matching dispatch record and verify the reported scope."
    if group["state"] == "reported_delivery" and not sides.get("approval"):
        return "identity_access", "Verify authorization for this transfer separately from network access."
    return None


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

        for check in item.get("field_checks", ()):
            if check["state"] != "field_match":
                yield dict(
                    owner=check["owner"],
                    state="gap" if check["state"] == "ambiguous" else "check_scope",
                    summary=check["summary"],
                    evidence=check["evidence"],
                )
        if lead := item.get("trace_lead"):
            yield dict(
                owner="dfir_evidence",
                state="check_scope",
                summary=lead["summary"],
                evidence=lead["evidence"],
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


def records_for(group, samples):
    for sample in samples:
        ref = sample["evidence"]
        if not any(ref in refs for refs in group["sides"].values()):
            continue
        positions = group.get("positions", {}).get(ref)
        for i, row in enumerate(sample.get("transfers", ()), 1):
            if positions is None or i in positions:
                yield row


def observations(group, samples):
    if group["state"] not in {"reported_delivery", "interrupted", "disputed"}:
        return
    sides = group["sides"]
    if not {"sender", "receiver"} <= sides.keys():
        return
    rows = list(records_for(group, samples))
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

    data = [group["state"], group["sides"], values]
    if group.get("positions"):
        data.append(group["positions"])
    return sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def decide(groups, samples, ask, cancelled):
    choices = {}
    decisions = []
    for group in groups:
        if samples[-1]["evidence"] not in group["evidence"]:
            continue
        values = observations(group, samples)
        if not values:
            continue
        if cancelled():
            return
        # The model only sees these four fields. Reuse equal projections
        # within this capture while binding each result to its own rows.
        projection = tuple(sorted(values.items()))
        if projection not in choices:
            choices[projection] = ask(dict(disposition=values), cancelled)
        choice = choices[projection]
        if cancelled():
            return
        if type(choice) is str and choice in ACTIONS:
            decisions.append(dict(binding=fingerprint(group, values), choice=choice))
    if decisions:
        return decisions[0] if len(decisions) == 1 else decisions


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
            if isinstance(decision, list):
                decision = next(
                    (
                        d
                        for d in decision
                        if isinstance(d, dict) and d.get("binding") == binding
                    ),
                    None,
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


def pending_audits(groups, samples, tab):
    """Return a local binding, never an identifier or a browser destination."""
    for group in groups:
        if group.get("followup_owner") != "identity_access":
            continue
        if not any(
            s["tab"] == tab and s["evidence"] in group["evidence"] for s in samples
        ):
            continue
        values = observations(group, samples)
        if (
            values
            and group.get("recommendation") == "authority"
            and group.get("agreement")
        ):
            yield fingerprint(group, values), group


def audit_request(groups, samples, tab):
    bindings = [k for k, _ in pending_audits(groups, samples, tab)]
    if bindings:
        return bindings[0] if len(bindings) == 1 else bindings


def audit_returns(groups, samples):
    """Recheck both the original question and the current evidence on every read."""
    for index, sample in enumerate(samples):
        request = (
            (sample.get("routing") or {}).get("supervision", {}).get("transfer_inquiry")
        )
        if not isinstance(request, dict) or request.get("page") != sample["page"].hex():
            continue
        prior = samples[:index]
        tab = sample["tab"]
        if not any(
            s["tab"] == tab and s["candidates"].get(sample["page"]) == "identity_access"
            for s in prior
        ):
            continue
        previous = assess(prior)
        replay(previous, prior)
        requested = request.get("binding")
        bindings = requested if isinstance(requested, list) else [requested]
        for binding, original in pending_audits(previous, prior, tab):
            if binding not in bindings:
                continue
            key = next(records_for(original, prior))["key"]
            refs = original["evidence"]
            matches = [
                r
                for r in sample["transfers"]
                if r["key"] == key and r["role"] == "approval"
            ]
            current = next(
                (
                    g
                    for g in groups
                    if set(refs) <= set(g["evidence"])
                    and any(r["key"] == key for r in records_for(g, samples))
                ),
                None,
            )
            if not current:
                continue
            if not matches:
                state = "unanswered"
                detail = "No matching authorization decision was validated on the selected audit page."
            elif current["state"] != "reported_delivery":
                state = "withheld"
                detail = "The authorization check cannot be relied on while transfer records conflict or remain incomplete."
            elif current["authority"] in {"approved", "denied"} and all(
                r["state"] == current["authority"] for r in matches
            ):
                state = current["authority"]
                detail = (
                    "The audit page reports "
                    + state
                    + " authorization for the matching delivery. Verify the source and scope."
                )
            else:
                state = "unanswered"
                detail = "The audit page did not establish an authorization decision."
            yield dict(
                owner="identity_access",
                state=state,
                summary=(current["label"] + " · " if "label" in current else "")
                + detail,
                positions=current.get("positions", {}),
                requested=list(refs),
                returned=sample["evidence"],
                evidence=list(
                    dict.fromkeys(
                        [
                            *refs,
                            sample["evidence"],
                            *(current["evidence"] if state == "withheld" else []),
                        ]
                    )
                ),
            )


def link_operations(groups, samples, paths):
    """Match an observed network success to a single corroborated transfer."""
    if not paths:
        return

    def key(row):
        return (row.get("entity"), row["subjects"].get("trace_id"), row["subjects"].get("account"),
                row.get("operation_id"), row["time"])

    # A second sender using the same binding prevents unique attribution,
    # including when its delivery is disputed or outside the preview.
    senders = defaultdict(set)
    for sample in samples:
        for row in sample.get("transfers", ()):
            if row["role"] == "sender":
                senders[key(row)].add(row["key"])
    from gabriel.identity.browser_sequences import REVIEW_TEXT

    for group in groups:
        if group["state"] not in {"reported_delivery", "disputed"}:
            continue
        rows = list(records_for(group, samples))
        matches = {key(row) for row in rows if row["role"] == "sender"}
        if len(matches) != 1:
            continue
        match = matches.pop()
        if match not in paths or len(senders[match]) != 1:
            continue
        if any(row.get("operation_id", match[3]) != match[3] for row in rows):
            continue
        path, end, code, decision_refs = paths[match]
        prefix = path[:end]
        if group["state"] == "disputed":
            # A unique sender binding can identify preceding observations.
            # It cannot prove dispatch, receipt, or authorization.
            if (prefix and all(r["state"] == "sent" for r in rows if r["role"] == "sender")
                    and all(step["evidence"] for step in prefix)):
                group["preceding_activity"] = list(prefix)
            continue
        timeline = list(prefix)
        for side, label in (("sender", "Sender reports dispatch"), ("receiver", "Recipient reports receipt")):
            row = next(r for r in rows if r["role"] == side)
            timeline.append(dict(time=row["time"], description=label, evidence=group["sides"][side]))
        summary = (
            "The sender matches a successful network operation by operation ID, trace, host, account and time. "
            + REVIEW_TEXT.get(code, "The network operation has no matching authorization record.")
            + f' Transfer authorization is {group["authority"]}. '
            "Verify the object and recipient independently. Shared records do not establish intent or data loss."
        )
        refs = [ref for step in prefix for ref in step["evidence"]]
        group["operation_link"] = dict(
            timeline=timeline, summary=summary, authorization=code or "unknown",
            evidence=list(dict.fromkeys(refs + decision_refs + group["evidence"])),
        )
