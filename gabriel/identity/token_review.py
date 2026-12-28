"""Correlate normalized identity telemetry locally. Never handle bearer values."""
from collections import defaultdict
from datetime import datetime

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


def assess(samples):
    groups = defaultdict(lambda: defaultdict(list))
    for sample in samples:
        for f in sample["facts"]:
            if f["type"] == "identity_token" and f["entity_id"]:
                key = f["entity_id"], f["data"]["token_id"]
                groups[key][
                    datetime.fromisoformat(f["event_time"].replace("Z", "+00:00"))
                ].append(f)
    findings = []
    for moments in groups.values():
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
    return sorted(findings, key=lambda x: list(GUIDANCE).index(x["code"]))


def questions(findings):
    for item in findings:
        yield {k: item[k] for k in ("owner", "state", "summary", "evidence")}
