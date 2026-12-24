"""Choose unresolved defensive comparisons from previously accepted tables."""
from datetime import datetime
from gabriel.identity import hunt_pivots as pivots
from gabriel.identity.hunt_challenges import known

MAX_SEARCHES = 12
PREFIX = "follow_"


def options(hunt, token):
    if "window" in hunt.blocked or not hunt.adaptive or not hunt.hypothesis:
        return {}
    groups = {q["stage"]: q for q in hunt.receipts}
    if "edges" not in groups or (
        not hunt.open_review and len(hunt.receipts) >= MAX_SEARCHES
    ):
        return {}
    if (
        not hunt.open_review
        and len(hunt.follow_checks) >= 2
        and not any(r["metrics"]["new_matches"] for r in hunt.follow_checks[-2:])
    ):
        return {}
    prefix = "follow_open_" if hunt.open_review else PREFIX
    used = list(hunt.windows)
    proposals = []

    def propose(stage, index, role, sender, field, priority, question):
        receipt = groups[stage]
        row = receipt["rows"][index]
        device, at = row["device"], row["starttime"]
        if (
            not token(device)
            or not token(row[field])
            and field == "program"
            or field == "actor"
            and not pivots.actor(row)
            or at
            > datetime.fromisoformat(receipt["at"].replace("Z", "+00:00")).timestamp()
            or any(d.lower() == device.lower() and abs(at - t) <= 900 for d, t in used)
        ):
            return
        # First revisit devices with unresolved observations, then distinct periods.
        seen = sum(d.lower() == device.lower() for d, _ in used)
        proposals.append(
            (
                (seen, priority, row["count"], at, index),
                role,
                dict(
                    device=device,
                    at=at,
                    anchor=row,
                    field=field,
                    role=role,
                    source=f"{receipt['ref']} row {index+1}",
                    request=dict(
                        sender=sender,
                        recipient=role,
                        stage=prefix + role,
                        skill="compare_context_labels",
                        evidence=[receipt["ref"]],
                        question=f"{receipt['ref']} row {index+1} · " + question,
                        answer=None,
                    ),
                ),
            )
        )

    access = groups.get("access", {}).get("rows", [])
    for first, last in pivots.named_destinations(access):
        propose(
            "access",
            access.index(first),
            "identity_access",
            "incident_scoping",
            "actor",
            0,
            "Does the account label recur on the originating device before explicit credential use?",
        )
        propose(
            "access",
            access.index(last),
            "incident_scoping",
            "identity_access",
            "actor",
            1,
            "Which distinct activities follow the remote login under the same account label?",
        )
    for i, row in enumerate(groups.get("connections", {}).get("rows", [])):
        if pivots.external(row["peer"]) and row["direction"].lower() in {
            "1",
            "true",
            "yes",
        }:
            propose(
                "connections",
                i,
                "threat_hunting",
                "threat_intelligence",
                "program",
                2,
                "Does file or DNS activity by this program precede the initiated public connection?",
            )
    for i, row in enumerate(groups.get("resources", {}).get("rows", [])):
        if row["category"] in {
            "archive",
            "download_path",
            "autorun_path",
            "executable_or_script",
        }:
            propose(
                "resources",
                i,
                "malware_memory_exploit",
                "threat_hunting",
                "program",
                3,
                "Does a later network group carry the same program label as this resource observation?",
            )
    for i, row in enumerate(groups.get("signals", {}).get("rows", [])):
        if row["signal"] == "process_review":
            propose(
                "signals",
                i,
                "alert_triage",
                "detection_engineering",
                "program",
                4,
                "Is there later file or network activity under the reviewed program label?",
            )
    result = {}
    for _, role, proposal in sorted(proposals, key=lambda x: x[0]):
        stage = prefix + role
        if stage not in hunt.blocked and PREFIX + role not in hunt.blocked:
            result.setdefault(stage, proposal)
    return result


def compare(proposal, rows, ref, seen):
    role = proposal["role"]
    field = proposal["field"]
    anchor = proposal["anchor"]
    classes = {
        "identity_access": {"file", "network", "dns", "task", "share"},
        "incident_scoping": {"file", "network", "dns", "task", "share"},
        "threat_hunting": {"file", "dns"},
        "malware_memory_exploit": {"network"},
        "alert_triage": {"file", "network"},
    }[role]
    before = role in {"identity_access", "threat_hunting"}
    matching = []
    unknown = different = 0
    for i, row in enumerate(rows, 1):
        if row["eventclass"] not in classes:
            continue
        gap = (
            anchor["starttime"] - row["endtime"]
            if before
            else row["starttime"] - anchor["endtime"]
        )
        if not 0 < gap <= 900:
            continue
        if (field == "actor" and not pivots.actor(row)) or not known(row[field]):
            unknown += 1
        elif row[field].lower() != anchor[field].lower():
            different += 1
        else:
            key = (
                row["device"].lower(),
                field,
                row[field].lower(),
                row["eventclass"],
                row["starttime"],
                row["endtime"],
            )
            if key not in seen:
                matching.append((i, row["eventclass"], gap))
                seen.add(key)
    evidence = [*proposal["request"]["evidence"], ref]
    examples = " ".join(
        f"{ref} row {i} · {kind} {gap}s {'before' if before else 'after'}."
        for i, kind, gap in matching[:5]
    )
    return dict(
        role=role,
        name="compare_context_labels",
        question=proposal["request"]["question"],
        evidence=evidence,
        links=[[proposal["source"], f"{ref} row {i}"] for i, _, _ in matching],
        metrics=dict(
            new_matches=len(matching),
            missing_labels=unknown,
            different_labels=different,
        ),
        finding=f"{proposal['source']} · {len(matching)} new {field} label matches on this device. {unknown} eligible groups lacked a usable label and {different} had another label. "
        + examples,
        challenge="Recurring names can describe separate sessions or processes. Background activity and clock differences remain plausible. A missing match in a capped window cannot exclude activity.",
    )


def decision_counts(hunt, token):
    """Only numerical summaries of offered alternatives leave the planner."""
    result = {}
    for stage, option in options(hunt, token).items():
        key = option["field"]
        anchor = option["anchor"]
        neighbors = 0
        for receipt in hunt.receipts:
            if receipt["ref"] in option["request"]["evidence"]:
                continue
            if any(
                r.get("device", "").lower() == option["device"].lower()
                and r.get(key, "").lower() == anchor[key].lower()
                and min(abs(r[k] - option["at"]) for k in ("starttime", "endtime"))
                <= 900
                for r in receipt["rows"]
            ):
                neighbors += 1
        previous = [c for c in hunt.follow_checks if c["role"] == option["role"]]
        result[stage] = [
            neighbors,
            sum(d.lower() == option["device"].lower() for d, t in hunt.windows),
            len(previous),
            sum(c["metrics"]["new_matches"] for c in previous),
        ]
    return result
