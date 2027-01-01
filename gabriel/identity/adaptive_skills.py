"""Case-local defensive skill compiler. Data only, no code loading or tool calls."""
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import combinations
from collections import defaultdict
import json

# These are typed observations, never page-provided operator or role names.
OWNERS = {
    "alert": "alert_triage",
    "coverage": "telemetry_health",
    "login": "identity_access",
    "credential_use": "identity_access",
    "task": "incident_scoping",
    "share": "incident_scoping",
    "process": "threat_hunting",
    "network": "threat_hunting",
    "file": "dfir_evidence",
    "dns": "threat_intelligence",
    "download_path": "malware_memory_exploit",
    "archive": "dfir_evidence",
    "autorun_path": "malware_memory_exploit",
    "executable_or_script": "malware_memory_exploit",
    "exposure": "exposure_vulnerability",
    "cloud": "cloud_supply_chain",
    "detection": "detection_engineering",
    "response_check": "response_remediation",
    "recovery": "recovery_learning",
    "identity": "identity_access",
}
BINDINGS = {"same_entity": 0, "device_program": 900, "device_account": 900}


@dataclass(frozen=True)
class Observation:
    kind: str
    key: tuple
    start: int
    end: int
    receipt: str
    row: str
    origin: str


def compile_rule(left, right, binding):
    # A new composition, never a Python, shell or browser instruction.
    if (
        left not in OWNERS
        or right not in OWNERS
        or left == right
        or binding not in BINDINGS
    ):
        raise ValueError("unsupported relation")
    return dict(
        version=1,
        owner=OWNERS[left],
        reviewer="detection_engineering"
        if OWNERS[left] != "detection_engineering"
        else "dfir_evidence",
        left=left,
        right=right,
        binding=binding,
        seconds=BINDINGS[binding],
        operation="cross_view" if binding == "same_entity" else "strict_sequence",
    )


def evaluate(rule, observations):
    targets = defaultdict(list)
    for b in observations:
        if b.kind == rule["right"] and b.key and all(b.key):
            targets[b.key].append(b)
    for a in observations:
        if a.kind != rule["left"]:
            continue
        for b in targets.get(a.key, ()):
            if a.receipt == b.receipt or a.origin == b.origin:
                continue
            if rule["operation"] == "cross_view" or (
                0 < b.start - a.end <= rule["seconds"]
            ):
                yield a, b


def review(rule):
    # Independently check the contract, then run boundary and mutation fixtures.
    if type(rule) is not dict or set(rule) != {
        "version",
        "owner",
        "reviewer",
        "left",
        "right",
        "binding",
        "seconds",
        "operation",
    }:
        return False
    left, right, binding = rule["left"], rule["right"], rule["binding"]
    if (
        not all(type(x) is str for x in (left, right, binding))
        or left == right
        or left not in OWNERS
        or right not in OWNERS
    ):
        return False
    if (
        type(rule["version"]) is not int
        or rule["version"] != 1
        or type(rule["seconds"]) is not int
    ):
        return False
    if rule["owner"] != OWNERS[left] or rule["reviewer"] != (
        "dfir_evidence"
        if OWNERS[left] == "detection_engineering"
        else "detection_engineering"
    ):
        return False
    timed = binding in {"device_program", "device_account"}
    if not timed and binding != "same_entity":
        return False
    if (rule["operation"], rule["seconds"]) != (
        ("strict_sequence", 900) if timed else ("cross_view", 0)
    ):
        return False
    a = Observation(left, ("a", "b"), 1, 10, "r1", "1", "s1")
    b = Observation(right, a.key, 910, 910, "r2", "2", "s2")
    probes = [
        (b, True),
        (replace(b, key=("a", "c")), False),
        (replace(b, key=()), False),
        (replace(b, receipt=a.receipt), False),
        (replace(b, origin=a.origin), False),
        (replace(b, kind=left), False),
        (replace(b, start=10), not timed),
        (replace(b, start=9), not timed),
        (replace(b, start=911, end=912), not timed),
    ]
    return all(
        bool(list(evaluate(rule, [trial, a]))) == expected for trial, expected in probes
    )


def apply(observations, binding, covered=(), prior_refs=frozenset()):
    """Synthesize missing joins, challenge each one and return only matching leads."""
    observations = [
        o
        for o in observations
        if o.origin
        and o.receipt
        and o.row
        and len(o.key) == (1 if binding == "same_entity" else 2)
        and all(o.key)
        and type(o.start) is int
        and type(o.end) is int
        and 0 <= o.start <= o.end
    ]
    kinds = sorted({o.kind for o in observations if o.kind in OWNERS})
    already = {frozenset(pair) for pair in covered}
    # Rebuild from the verified prefix. Never deserialize or trust a saved rule.
    previous = {}
    if prior_refs:
        prefix = [o for o in observations if o.receipt in prior_refs]
        for run in apply(prefix, binding, already):
            rule = run["rule"]
            previous[rule["left"], rule["right"]] = rule
    for a, b in combinations(kinds, 2):
        for left, right in [(a, b)] if binding == "same_entity" else [(a, b), (b, a)]:
            prior = previous.get((left, right))
            rule = prior or compile_rule(left, right, binding)
            if not review(rule):
                continue
            links = []
            seen = set()
            fresh = 0
            for first, last in evaluate(rule, observations):
                if (
                    first.kind != left
                    or last.kind != right
                    or first.key != last.key
                    or first.origin == last.origin
                    or first.receipt == last.receipt
                    or first.row == last.row
                    or (
                        binding != "same_entity"
                        and not first.end < last.start <= first.end + 900
                    )
                ):
                    links = []
                    break
                if frozenset((first.row, last.row)) in already:
                    continue
                signature = (first.key, first.start, first.end, last.start, last.end)
                if signature in seen:
                    continue
                seen.add(signature)
                if first.receipt not in prior_refs or last.receipt not in prior_refs:
                    fresh += 1
                if len(links) < 5:
                    links.append([first.row, last.row])
            if not links:
                continue
            raw = json.dumps(rule, sort_keys=True, separators=(",", ":")).encode()
            yield dict(
                rule=rule,
                rule_id=sha256(raw).hexdigest(),
                links=links,
                match_count=len(seen),
                rebuilt_from_prior_evidence=prior is not None,
                new_matches=fresh,
                review="passed",
                fixtures=9,
                status="applied_locally",
                external_actions=False,
                quality_qualified=False,
            )


def browser_rules(samples):
    items = []
    for sample in samples:
        for f in sample["facts"]:
            if not f["entity_id"] or not sample.get("fact_keys", {}).get(f["id"]):
                continue
            kind = f["type"]
            if kind == "activity":
                kind = f["data"]["category"]
                if kind == "authentication":
                    kind = "login"
            items.append(
                Observation(
                    kind,
                    (f["entity_id"],),
                    0,
                    0,
                    sample["evidence"],
                    sample["evidence"],
                    sample["tab"],
                )
            )
    return list(apply(items, "same_entity"))


def hunt_rules(receipts, challenges, inherited=0):
    from gabriel.identity.hunt_challenges import known
    from gabriel.identity.hunt_pivots import actor

    items = defaultdict(list)
    prior_refs = frozenset(r["ref"] for r in receipts[:inherited])
    for receipt in receipts:
        stage = receipt["stage"]
        for i, row in enumerate(receipt["rows"], 1):
            if stage == "resources":
                kind = row["category"]
            elif stage == "connections":
                kind = "network"
            elif stage == "signals" and row["signal"] == "process_review":
                kind = "process"
            elif stage == "access":
                kind = {
                    "explicit_credentials": "credential_use",
                    "remote_login": "login",
                    "task_event": "task",
                    "share_event": "share",
                }.get(row["access"])
            else:
                kind = row.get("eventclass")
                if kind == "authentication":
                    kind = "login"
            if "starttime" not in row or "endtime" not in row:
                continue
            if kind not in OWNERS or not known(row.get("device", "")):
                continue
            for field, binding in (
                ("program", "device_program"),
                ("actor", "device_account"),
            ):
                if not known(row.get(field, "")) or (
                    field == "actor" and not actor(row)
                ):
                    continue
                label = (row["device"].lower(), row[field].lower())
                items[binding].append(
                    Observation(
                        kind,
                        label,
                        row["starttime"],
                        row["endtime"],
                        receipt["ref"],
                        f"{receipt['ref']} row {i}",
                        "context"
                        if stage == "window" or stage.startswith("follow_")
                        else stage,
                    )
                )
    covered = [
        pair
        for c in challenges
        for link in c.get("links", [])
        if isinstance(link, (tuple, list))
        for pair in combinations(link, 2)
        if all(type(x) is str for x in pair)
    ]
    return [
        run
        for binding, entries in sorted(items.items())
        for run in apply(entries, binding, covered, prior_refs)
    ]


def coverage(roles):
    from gabriel.identity.catalog_skills import SKILLS

    used = {
        run["name"]
        for role, result in roles.items()
        for run in [result["skill"], *result["additional_skills"]]
        if run.get("executed") and SKILLS.get(run.get("name")) == role
    }
    by_role = {
        role: dict(
            registered=sum(owner == role for owner in SKILLS.values()),
            executed=sorted(n for n in used if SKILLS[n] == role),
            primary=result["skill"]["status"],
        )
        for role, result in roles.items()
    }
    return dict(
        registered=len(SKILLS), executed=len(used), names=sorted(used), by_role=by_role
    )


def render(report):
    from html import escape

    counts = report.get("catalog")
    if not counts:
        return ""
    runs = report.get("adaptive_skills", [])
    body = [
        f'<h3>Gabriel · Blue team lead</h3><p>{int(counts["executed"])} of {int(counts["registered"])} registered checks ran. '
        f"{len(runs)} additional local checks passed automatic review and found possible links.</p>"
    ]
    packets = int(report.get("packet_count", 1))
    if packets > 1:
        body.append(
            f"<p>Checks ran on {packets} separate batches. A check may miss links "
            "between batches. Counts can overlap.</p>"
        )
    omitted = sum(
        int(source.get("table_stats", {}).get("skipped", 0))
        for source in report.get("sources", [])
        if isinstance(source, dict)
    )
    if omitted:
        body.append(f"<p>Table rows skipped during interpretation: {omitted}.</p>")
    incomplete = sorted(
        {
            check["name"].replace("_", " ")
            for role in report.get("roles", {}).values()
            for check in [role.get("skill", {}), *role.get("additional_skills", [])]
            if check.get("metrics", {}).get("verification_incomplete")
        }
    )
    if incomplete:
        body.append(
            "<details open><summary>Source verification incomplete for "
            f"{len(incomplete)} checks</summary><p>{escape(', '.join(incomplete))}</p>"
            "<p>Review the linked evidence before relying on these results.</p></details>"
        )
    for role, row in report.get("roles", {}).items():
        if row.get("unavailable_batches"):
            body.append(
                f"<p>{escape(role.replace('_',' '))} could not review {int(row['unavailable_batches'])} batches.</p>"
            )
    if counts.get("by_role"):
        body.append(
            "<details><summary>Specialist coverage and missing inputs</summary><ul>"
        )
        for role, row in counts["by_role"].items():
            names = ", ".join(n.replace("_", " ") for n in row["executed"])
            body.append(
                f'<li>{escape(role.replace("_"," "))} · {len(row["executed"])}/{int(row["registered"])} · primary check {escape(row["primary"])} {escape(names)}</li>'
            )
        body.append("</ul></details>")
    peers = [
        (role, item["peer_review"])
        for role, item in report.get("roles", {}).items()
        if "peer_review" in item
    ]
    if peers:
        body.append(
            f"<details><summary>{len(peers)} local peer reviews</summary><p>Shared labels and shared sources do not establish independent corroboration.</p><ul>"
        )
        for role, reply in peers:
            text = f'{role} → {reply["recipient"]} · {reply["skill"]} · {reply["status"]} · {", ".join(reply["evidence"])}'
            if reply.get("basis") == "shared_entity":
                text += " · shared entity with " + ", ".join(reply["request_refs"])
            else:
                text += " · shared source"
            if reply.get("disputed"):
                text += " · conflicting observations require review"
            body.append("<li>" + escape(text.replace("_", " ")) + "</li>")
        body.append("</ul></details>")
    if counts.get("hypotheses"):
        body.append(
            f'<p>{len(counts["hypotheses"])} registered checks only raised questions. Authorization and baseline remain unknown.</p>'
        )
    if runs:
        body.append(
            "<p>These experimental leads may reflect shared labels or clock differences. They do not confirm an incident or qualify a new catalog skill.</p>"
        )
    for run in runs:
        rule = run["rule"]
        title = " · ".join(
            rule[k].replace("_", " ") for k in ("owner", "left", "right", "binding")
        )
        condition = (
            "Different tabs with a shared entity"
            if rule["operation"] == "cross_view"
            else "Different sources, second group starts 1–900 seconds after the first ends"
        )
        reuse = (
            f'Rebuilt from prior evidence and retested. {int(run["new_matches"])} new matches. '
            if run.get("rebuilt_from_prior_evidence")
            else ""
        )
        refs = "; ".join(" → ".join(pair) for pair in run["links"])
        body.append(
            f'<details><summary>{escape(title)} · {int(run["match_count"])} possible links</summary>'
            f'<p>{condition}. Automatic review passed {int(run["fixtures"])} tests. Applied locally. '
            f'{reuse}Check {escape(run["rule_id"][:12])}. Sample evidence: {escape(refs)}</p></details>'
        )
    return "".join(body)
