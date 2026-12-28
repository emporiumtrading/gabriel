"""Correlate normalized identity telemetry locally. Never handle bearer values."""
from collections import defaultdict
from datetime import datetime
from hashlib import sha256
import json
import subprocess

# Fixed context is the only part shared with the device supervisor.
GUIDANCE = {
    "revoked_success": "The same record reports revoked status and success. Verify effective time and enforcement promptly.",
    "after": "Success followed reported revocation. Check effective time, clock differences and possible reinstatement promptly.",
    "unexpected": "The reported audience was unexpected on successful use. Verify resource mapping and permission promptly.",
    "conflict": "Token records disagree at the same time. Compare original records and clock precision.",
    "reactivated": "Active status followed reported revocation. Check for authorized reinstatement or identifier reuse.",
    "before": "Success preceded revocation. Verify approval and check for any later use.",
    "denied": "Use was denied. Check for separate successful attempts before inferring containment.",
    "unknown": "The effective token state is missing for successful use. Seek the identity audit trail.",
}
OWNERS = {
    "revoked_success": "identity_access",
    "after": "identity_access",
    "unexpected": "incident_scoping",
    "conflict": "dfir_evidence",
    "reactivated": "identity_access",
    "before": "incident_scoping",
    "denied": "threat_hunting",
    "unknown": "identity_access",
}
ROUTES = frozenset(OWNERS.values())


def assess(samples, *, private=False):
    groups = defaultdict(lambda: defaultdict(list))
    for sample in samples:
        for f in sample["facts"]:
            if f["type"] == "identity_token" and f["entity_id"]:
                key = f["entity_id"], f["data"]["token_id"]
                groups[key][
                    datetime.fromisoformat(f["event_time"].replace("Z", "+00:00"))
                ].append(f)
    findings = []
    for key, moments in groups.items():
        ordered = sorted(moments)
        revocations = [
            t
            for t in ordered
            if any(f["data"]["state"] == "revoked" for f in moments[t])
        ]
        revoked = active = None
        for t in ordered:
            rows = moments[t]
            states = {f["data"]["state"] for f in rows} - {"unknown"}
            outcomes = {f["data"]["outcome"] for f in rows} - {"unknown"}
            audiences = {
                f["data"]["audience"] for f in rows if f["data"]["outcome"] == "success"
            } - {"unknown"}
            prior_revoked = revoked
            if "revoked" in states:
                revoked = t
            if "active" in states:
                active = t
            times = {t}
            if len(states) > 1 or len(outcomes) > 1 or len(audiences) > 1:
                code = "conflict"
            elif "denied" in outcomes:
                code = "denied"
                if revoked is not None:
                    times.add(revoked)
            elif "success" not in outcomes:
                continue
            elif revoked is not None and active == revoked:
                code = "conflict"
                times.add(revoked)
            elif revoked is not None and (active is None or active < revoked):
                times.add(revoked)
                if t == revoked and not any(
                    f["data"]["state"] == "revoked"
                    and f["data"]["outcome"] == "success"
                    for f in rows
                ):
                    code = "conflict"
                else:
                    code = "revoked_success" if t == revoked else "after"
            elif "unexpected" in audiences:
                code = "unexpected"
            elif prior_revoked is not None:
                code = "reactivated"
                times.update([prior_revoked, active])
            elif revocations:
                code = "before"
                times.add(revocations[0])
            elif not states:
                code = "unknown"
            else:
                continue
            latest = max((v for v in [active, revoked] if v is not None), default=None)
            if latest is not None:
                times.add(latest)
            timeline = []
            for at in sorted(times):
                observations = defaultdict(list)
                for fact in moments[at]:
                    data = fact["data"]
                    label = f'Status {data["state"]} · outcome {data["outcome"]} · audience {data["audience"]}'
                    observations[label].append(fact["evidence_id"])
                for label, ids in sorted(observations.items()):
                    timeline.append(
                        dict(
                            time=at.isoformat().replace("+00:00", "Z"),
                            evidence=list(dict.fromkeys(ids)),
                            description=label,
                        )
                    )
            refs = list(
                dict.fromkeys(ref for step in timeline for ref in step["evidence"])
            )
            summary = GUIDANCE[code]
            findings.append(
                dict(
                    code=code,
                    owner=OWNERS[code],
                    state="prompt_review"
                    if code in {"after", "unexpected", "revoked_success"}
                    else "check_scope",
                    summary="Token review · " + summary,
                    evidence=refs,
                    timeline=timeline,
                )
            )
            if private and outcomes:
                # Project the last reported state at or before use. Later changes
                # are retained in the cited history but cannot change that state.
                status = "unknown"
                if latest is not None:
                    status = "active" if latest == active else "revoked"
                    if active == revoked or (
                        t == revoked
                        and "success" in outcomes
                        and not any(
                            f["data"]["state"] == "revoked"
                            and f["data"]["outcome"] == "success"
                            for f in rows
                        )
                    ):
                        status = "conflicting"
                targets = {
                    f["data"]["audience"]
                    for f in rows
                    if f["data"]["outcome"] != "unknown"
                } - {"unknown"}
                values = dict(
                    status=status,
                    outcome=next(iter(outcomes))
                    if len(outcomes) == 1
                    else "conflicting",
                    audience="conflicting"
                    if len(targets) > 1
                    else next(iter(targets), "unknown"),
                )
                binding = sha256(
                    json.dumps([key, timeline, values], sort_keys=True).encode()
                ).hexdigest()
                findings[-1].update(_input=values, _binding=binding, _use=(key, t))
    return sorted(findings, key=lambda x: list(GUIDANCE).index(x["code"]))


def questions(findings):
    for item in findings:
        yield {k: item[k] for k in ("owner", "state", "summary", "evidence")}


FIELDS = {
    "outcome": {"success", "denied", "conflicting"},
    "status": {"revoked", "active", "unknown", "conflicting"},
    "audience": {"expected", "unexpected", "unknown", "conflicting"},
}
ACTIONS = {
    "escalate": "Prompt review",
    "verify": "Verify context",
    "retry": "Check for other attempts",
    "reconcile": "Reconcile records",
}
FOLLOWUPS = {
    "effective policy": (
        "identity_access",
        "Check when the issuer applied the effective policy.",
    ),
    "resource scope": (
        "incident_scoping",
        "Verify the intended resource and approved scope.",
    ),
    "source clocks": (
        "dfir_evidence",
        "Compare timestamps against the original records.",
    ),
    "later attempts": (
        "threat_hunting",
        "Look for separate later attempts and their outcomes.",
    ),
}


# Only a question category survives into a new run. It authorizes no destination.
RESUME_CODES = {
    "effective policy": ("issuerPolicy", "issuer audit", "effective policy"),
    "resource scope": ("resourceScope", "resource record", "authorized scope"),
    "source clocks": ("sourceClocks", "original records", "clock precision"),
    "later attempts": ("laterAttempts", "activity log", "later access outcomes"),
}
RESUME_CHECKS = {
    code: (FOLLOWUPS[question][0], source, field)
    for question, (code, source, field) in RESUME_CODES.items()
}


def open_checks(report):
    for item in report.get("token_reviews", ()):
        code = item.get("followup_check")
        if code not in RESUME_CHECKS or item.get("followup_owner") != RESUME_CHECKS[code][0]:
            continue
        if item.get("later_attempt", {}).get("state") == "success":
            continue
        yield code, item["followup_owner"]


def validate(values):
    if (
        type(values) is not dict
        or values.keys() != FIELDS.keys()
        or any(
            type(values[k]) is not str or values[k] not in domain
            for k, domain in FIELDS.items()
        )
    ):
        raise ValueError("Invalid use evidence")
    return values


def accepted(values, reply):
    validate(values)
    if (
        type(reply) is not dict
        or reply.keys() != set(FIELDS) | {"recommendation", "question"}
        or any(reply[k] != v for k, v in values.items())
        or type(reply["recommendation"]) is not str
        or reply["recommendation"] not in ACTIONS
        or type(reply["question"]) is not str
        or reply["question"] not in FOLLOWUPS
    ):
        return None
    return reply


def propose(model, values, check):
    validate(values)
    prompt = "Identity evidence review. Use outcome: {outcome}. Audience: {audience}. Status at use: {status}.".format(
        **values
    )
    check()
    raw = subprocess.run(
        [model],
        input=prompt + "\n",
        capture_output=True,
        text=True,
        timeout=12,
        check=True,
    ).stdout
    check()
    return accepted(values, json.loads(raw)) if len(raw) <= 512 else None


def decide(samples, ask, cancelled):
    decisions = []
    cache = {}
    for finding in assess(samples, private=True)[:16]:
        values = finding.get("_input")
        if not values or samples[-1]["evidence"] not in finding["evidence"]:
            continue
        if cancelled():
            return None
        key = tuple(sorted(values.items()))
        if key not in cache:
            cache[key] = accepted(
                values, ask({"identity_observation": values}, cancelled)
            )
        if cancelled():
            return None
        decisions.append(dict(binding=finding["_binding"], answer=cache[key]))
    return decisions or None


def later_attempts(samples, requests):
    """Answer reviewer questions from retained observations, independent of arrival order."""
    if not requests:
        return
    histories = defaultdict(lambda: defaultdict(list))
    for sample in samples:
        for fact in sample["facts"]:
            if fact["type"] != "identity_token":
                continue
            key = fact["entity_id"], fact["data"]["token_id"]
            if key in requests:
                at = datetime.fromisoformat(fact["event_time"].replace("Z", "+00:00"))
                histories[key][at].append(fact)

    for key, moments in histories.items():
        success = denial = None
        for at in sorted(moments, reverse=True):
            # Answer before indexing this instant. Tied observations cannot be retries.
            if at in requests[key]:
                item = requests[key][at]
                if success or denial:
                    item["later_attempt"] = success or denial
                else:
                    item["later_attempt"] = dict(
                        state="open", evidence=item["evidence"],
                        summary="No later attempt matched in retained records. Coverage remains partial.",
                    )
            rows = moments[at]
            outcomes = {f["data"]["outcome"] for f in rows} - {"unknown"}
            if not outcomes:
                continue
            states = {f["data"]["state"] for f in rows} - {"unknown"}
            targets = {f["data"]["audience"] for f in rows
                       if f["data"]["outcome"] == "success"} - {"unknown"}
            disputed = len(outcomes) > 1 or len(states) > 1 or len(targets) > 1
            state = "conflict" if disputed else next(iter(outcomes))
            message = {
                "success": "Later success reported for the same subject and token. Verify authorization.",
                "denied": "Later denial reported for the same subject and token. Further use remains possible.",
                "conflict": "Later attempt has conflicting records. Reconcile the original sources.",
            }[state]
            result = dict(
                state=state,
                summary=at.isoformat().replace("+00:00", "Z") + " · " + message,
                evidence=list(dict.fromkeys(f["evidence_id"] for f in rows)),
            )
            # Preserve the first subsequent clear success despite intervening denials.
            if state == "success":
                success = result
            elif state == "conflict" or not denial or denial["state"] != "conflict":
                denial = result


def replay(samples, deliveries=(), traces=()):
    findings = assess(samples, private=True)
    uses = {}
    requests = defaultdict(dict)
    for item in findings:
        use = item.pop("_use", None)
        if use:
            uses[use] = item
        values = item.pop("_input", None)
        binding = item.pop("_binding", None)
        if not values:
            continue
        for sample in reversed(samples):
            if sample["evidence"] not in item["evidence"]:
                continue
            routing = (sample.get("routing") or {}).get("supervision", {})
            records = routing.get("identity_assessments", [])
            if type(records) is not list or len(records) > 16:
                continue
            matches = [
                r for r in records if type(r) is dict and r.get("binding") == binding
            ]
            if not matches:
                continue
            reply = (
                accepted(values, matches[0].get("answer"))
                if len(matches) == 1
                else None
            )
            if not reply:
                item[
                    "model_review"
                ] = "No validated on-device recommendation. Review the source records."
                break
            expected = {
                "after": "escalate",
                "revoked_success": "escalate",
                "unexpected": "escalate",
                "denied": "retry",
                "conflict": "reconcile",
            }.get(item["code"], "verify")
            decision = reply["recommendation"]
            owner, followup = FOLLOWUPS[reply["question"]]
            item.update(
                agreement=expected == decision,
                recommendation=decision,
                followup_owner=owner,
                followup_check=RESUME_CODES[reply["question"]][0],
                model_review="On-device recommendation · "
                + ACTIONS[decision]
                + ". "
                + followup,
            )
            if use and reply["question"] == "later attempts":
                key, instant = use
                requests[key][instant] = item
            if not item["agreement"]:
                item[
                    "model_review"
                ] += " The model and evidence checks disagree. Request analyst review."
            break
    later_attempts(samples, requests)
    if deliveries and uses:
        link_deliveries(samples, deliveries, uses, traces)
    return findings


LINK_GUIDANCE = {
    "urgent": "Reported delivery coincides with a flagged token use. Verify issuer enforcement and the recipient's approved scope. Delivery approval does not authorize token use.",
    "conflict": "A reported delivery coincides with a denied or disputed token use. Check the clocks and original sender records before attributing the transfer.",
    "context": "Reported delivery coincides with token use. Check authorization independently. Matching identifiers and time alone do not establish cause.",
}


def link_deliveries(samples, deliveries, uses, traces):
    """Require a unique explicit sender binding. Never join on account or time alone."""
    from gabriel.identity.browser_delivery import records_for

    def join_key(row):
        return row.get("token_key"), datetime.fromisoformat(
            row["time"].replace("Z", "+00:00")
        )

    candidates = defaultdict(set)
    for sample in samples:
        for row in sample.get("transfers", ()):
            if row["role"] == "sender" and row.get("token_key"):
                candidates[join_key(row)].add(row["key"])
    for group in deliveries:
        if group["state"] != "reported_delivery":
            continue
        rows = list(records_for(group, samples))
        keys = {join_key(row) for row in rows if row["role"] == "sender"}
        if len(keys) != 1:
            continue
        key = keys.pop()
        use = uses.get(key)
        if not use or len(candidates[key]) != 1:
            continue
        if use["code"] in {"conflict", "denied"}:
            state, owner = "conflict", "dfir_evidence"
        elif use["state"] == "prompt_review":
            state, owner = "urgent", "incident_scoping"
        else:
            state, owner = "context", "identity_access"
        trace = group.get("trace_lead", {})
        refs = list(
            dict.fromkeys(
                use["evidence"] + trace.get("evidence", []) + group["evidence"]
            )
        )
        # Preserve citation boundaries even when records share a timestamp.
        timeline = [
            dict(step, description="Token · " + step["description"])
            for step in use["timeline"]
        ]
        if trace:
            for step in traces[trace["trace"] - 1]["steps"]:
                if step["number"] in trace["steps"]:
                    timeline.append(
                        dict(
                            time=step["time"],
                            description=f'Trace step {step["number"]} · {step["category"]} ({step["outcome"]})',
                            evidence=step["evidence"],
                        )
                    )
        for role, citations in group["sides"].items():
            event = next(r for r in rows if r["role"] == role)
            timeline.append(
                dict(
                    time=event["time"],
                    description=f'{role.title()} · {event["state"]}',
                    evidence=citations,
                )
            )
        timeline.sort(
            key=lambda step: datetime.fromisoformat(step["time"].replace("Z", "+00:00"))
        )
        group["identity_link"] = dict(
            timeline=timeline,
            state=state,
            owner=owner,
            summary="Token and delivery review · " + LINK_GUIDANCE[state],
            evidence=refs,
            use_time=key[1].isoformat().replace("+00:00", "Z"),
            use_evidence=use["evidence"],
            trace_steps=trace.get("steps", []),
        )
