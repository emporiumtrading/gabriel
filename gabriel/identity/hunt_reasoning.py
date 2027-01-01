"""Evidence-limited AI opinions. Untrusted replies never grant actions or alter evidence."""
import json
import re

FOCUS = {
    "telemetry_health": "Which evidence source or field gap could bias this investigation?",
    "dfir_evidence": "What can the observed ordering and counter evidence actually establish?",
    "alert_triage": "What merits investigation and what could be a false positive?",
    "incident_scoping": "What plausible impact remains outside the observed sample?",
    "threat_hunting": "Which test could most clearly separate the competing explanations?",
    "identity_access": "What would connect activity to a session instead of a shared label?",
    "threat_intelligence": "What would distinguish expected service traffic from suspicious traffic?",
    "detection_engineering": "How could we challenge a noisy alert using baseline evidence?",
    "malware_memory_exploit": "Could ordinary software explain the resource and network observations?",
    "cloud_supply_chain": "What evidence would actually establish a cloud or supplier connection?",
    "exposure_vulnerability": "Which exposure claims lack direct evidence?",
    "response_remediation": "Which verification is needed before recommending any containment?",
    "recovery_learning": "What evidence would be needed to confirm recovery?",
}

# Only literals defined here can become observations in a provider request.
CHECKS = {
    "check_repeated_network_intervals": "regular network timing under a shared program and device label",
    "compare_recurring_peer_groups": "aggregate destination counts consistent with recurring activity",
    "verify_recurring_destination": "initiated destination counts match at five observed seconds",
    "check_interleaved_resources": "resource group between recurring network observations",
    "compare_outbound_counters": "positive outbound counters during a public connection interval",
    "test_ordered_resource_and_network_groups": "program, resource and network groups share labels and time order",
    "compare_resource_and_public_connection": "resource activity before public connection under shared labels",
}
FIELDS = {
    "outrows": "positive outbound counters with destinations",
    "auditrows": "object access audit fields",
    "mailrows": "message and recipient fields",
    "webrows": "web request fields",
    "zonerows": "download origin marker fields",
}
OBSERVATIONS = (
    set(CHECKS.values())
    | {
        f"{v} {state} in sample"
        for v in FIELDS.values()
        for state in ("present", "not observed")
    }
    | {
        "remote login group observed",
        "explicit credential use group observed",
        "initiated public connection group observed",
    }
)


def observations(report):
    """Map fixed, non-identifying observations to local citations, never send citations."""
    result = {}
    for q in report["receipts"]:
        for i, row in enumerate(q["rows"], 1):
            label = None
            if q["stage"] == "access":
                label = {
                    "remote_login": "remote login group observed",
                    "explicit_credentials": "explicit credential use group observed",
                }.get(row["access"])
            elif q["stage"] == "connections" and row["direction"].lower() in {
                "1",
                "yes",
                "true",
            }:
                from gabriel.identity.hunt_pivots import external

                if external(row["peer"]):
                    label = "initiated public connection group observed"
            if label:
                result.setdefault(label, []).append(f"{q['ref']} row {i}")
        if q["stage"] == "inventory" and q["rows"]:
            for field, description in FIELDS.items():
                if all(field in r for r in q["rows"]):
                    status = (
                        "present"
                        if any(r[field] for r in q["rows"])
                        else "not observed"
                    )
                    result[f"{description} {status} in sample"] = [q["ref"]]
    for item in report["challenges"]:
        if item["name"] in CHECKS and item["links"]:
            result.setdefault(CHECKS[item["name"]], []).extend(item["evidence"])
    return result


# Local routing only. Do not expand the approved provider vocabulary.
LOCAL_GROUPS = {
    "signals": (
        "signal",
        {
            "process_review": "program group flagged for review",
            "process": "program execution group",
            "process_access": "process access group",
            "registry": "registry activity group",
            "file": "file activity group",
            "network": "network activity group",
        },
    ),
    "resources": (
        "category",
        {
            "archive": "archive resource group",
            "download_path": "resource in a download location",
            "autorun_path": "resource in a startup location",
            "executable_or_script": "executable or script resource group",
        },
    ),
}
LOCAL_OBSERVATIONS = OBSERVATIONS | {
    label for _, mapping in LOCAL_GROUPS.values() for label in mapping.values()
}


def local_observations(report):
    """Append evidence without renumbering earlier observations."""
    result = observations(report)
    for receipt in report["receipts"]:
        schema = LOCAL_GROUPS.get(receipt["stage"])
        if not schema:
            continue
        field, mapping = schema
        for index, row in enumerate(receipt["rows"], 1):
            label = mapping.get(row.get(field))
            if label:
                result.setdefault(label, []).append(f"{receipt['ref']} row {index}")
    return result


def messages(role, facts, prior=None):
    if (
        role not in FOCUS
        or not facts
        or not set(facts) <= OBSERVATIONS
        or len(set(facts)) != len(facts)
    ):
        raise ValueError("unapproved evidence")
    packet = dict(
        specialist=role,
        question=FOCUS[role],
        observations={f"E{i}": v for i, v in enumerate(facts, 1)},
    )
    if prior:
        sender, ref = prior
        if sender not in FOCUS or ref not in packet["observations"]:
            raise ValueError("invalid handoff")
        packet["observations"] = {ref: packet["observations"][ref]}
        packet["challenge_this_observation_from"] = dict(
            specialist=sender, reference=ref
        )
    return [
        dict(
            role="system",
            content='Defensive review. No tools. Return only JSON {"reference":"<ID>","hypothesis":"May ...","alternative":"Could ...","question":"...?"}. Cite the most relevant supplied ID for your role, using the prior reference if present. Two different possible explanations and one read-only evidence question. Under 15 words each. No claims of observed details, names or commands.',
        ),
        dict(role="user", content=json.dumps(packet, separators=(",", ":"))),
    ]


def opinion(choice, facts):
    msg = choice["message"]
    if (
        choice.get("finish_reason") != "stop"
        or msg.get("tool_calls")
        or msg.get("function_call")
    ):
        raise ValueError("unsupported completion")
    content = msg["content"].strip()
    match = re.fullmatch(r"```(?:json)?\s*([\s\S]*?)\s*```", content, re.I)

    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate key")
        return dict(pairs)

    data = json.loads(match[1] if match else content, object_pairs_hook=unique)
    if type(data) is not dict or set(data) != {
        "reference",
        "hypothesis",
        "alternative",
        "question",
    }:
        raise ValueError("wrong fields")
    if data["reference"] not in {f"E{i}" for i in range(1, len(facts) + 1)}:
        raise ValueError("invalid evidence reference")
    for key in ("hypothesis", "alternative", "question"):
        text = data[key]
        if (
            type(text) is not str
            or not 8 <= len(text) <= 350
            or not text.isprintable()
            or re.search(r"[<>`]|://", text)
        ):
            raise ValueError("invalid opinion")
        if key != "question" and re.search(
            r"\b(?:observed|confirmed|proven|verified|established|demonstrates|proves)\b",
            text,
            re.I,
        ):
            raise ValueError("unsupported certainty")
    if data["hypothesis"].casefold() == data["alternative"].casefold():
        raise ValueError("duplicate explanations")
    return data


def render_opinions(evidence, results, *, heading=True):
    """Local view. AI suggestions cannot be replayed as evidence or browser actions."""
    from html import escape

    out = [
        "<h2>Specialist hypotheses</h2><p>AI suggestions for review. Citations point to the observation only. No proposed action has been executed.</p>"
    ]
    if not heading:
        out = []
    for role in FOCUS:
        rows = [r for r in results if r["role"] == role]
        if not rows:
            continue
        out.append("<section><h3>" + escape(role.replace("_", " ").title()) + "</h3>")
        for row in rows:
            out.append(
                "<small>"
                + escape(row["provider"].title())
                + " · "
                + escape(row["model"])
                + "</small>"
            )
            data = row["opinion"]
            if data is None:
                out.append("<p>Response excluded · " + escape(row["status"]) + "</p>")
                continue
            choice = {"finish_reason": "stop", "message": {"content": json.dumps(data)}}
            opinion(choice, list(evidence))
            ref = data["reference"]
            fact = list(evidence)[int(ref[1:]) - 1]
            if row.get("prior"):
                sender, selected = row["prior"]
                if sender not in FOCUS or selected != ref:
                    raise ValueError("invalid handoff")
                out.append(
                    "<p>Reviewing the observation selected by "
                    + escape(sender.replace("_", " ").title())
                    + "</p>"
                )
            out.append(
                "<p><strong>"
                + escape(fact.capitalize())
                + "</strong> · "
                + escape(", ".join(evidence[fact]))
                + "</p>"
            )
            for field, label in (
                ("hypothesis", "Hypothesis"),
                ("alternative", "Alternative"),
                ("question", "Question to test"),
            ):
                out.append("<p><b>" + label + "</b> · " + escape(data[field]) + "</p>")
        out.append("</section>")
    return "".join(out)


def review_page(report, results):
    """Create an offline appendix, kept separate from the verified evidence."""
    evidence = observations(report)
    accepted = [r for r in results if r["opinion"]]
    roles = {r["role"] for r in accepted}
    cited = {r["opinion"]["reference"] for r in accepted}
    inputs = sum(r["inputs"] for r in results)
    outputs = sum(r["outputs"] for r in results)
    body = render_opinions(evidence, results)
    from html import escape

    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <title>Gabriel · Specialist review</title>
    <style>
    body{{margin:auto;max-width:880px;padding:4vw;background:#0c1725;color:#deeaf4;font:17px/1.55 system-ui}}
    h1,h2,h3,b,strong{{color:#f5ce8b}}h1{{line-height:1.15}}small{{color:#a6cbe3}}
    section,header{{border-bottom:1px solid #425569;padding:1rem 0}}li{{padding:.25rem}}
    </style><header><small>GABRIEL / OFFLINE CASE REVIEW · {len(report["receipts"])} SAVED TABLES</small>
    <h1>{len(roles)} of {len(FOCUS)} specialists returned reviewable suggestions</h1>
    <p>{len(results)} requests · {len(results)-len(accepted)} excluded · {inputs+outputs:,} tokens including excluded attempts</p>
    <p>{sum(bool(r.get("prior")) for r in accepted)} replies reviewed a reference selected by another specialist. Only the observation and role were shared. No model received another model’s prose.</p>
    <p><strong>Local assessment</strong> · {escape(report["assessment"])}</p></header>
    <h2>Evidence coverage</h2><p>Specialists cited {len(cited)} of {len(evidence)} observations. A citation checks the reference, not the explanation. Claims about compromise, transfers, attribution and recovery need independent evidence.</p>
    <ol>{"".join(f'<li>E{i} · {escape(label)} · {sum(r["opinion"]["reference"] == "E"+str(i) for r in accepted)} citations</li>' for i,label in enumerate(evidence,1))}</ol>
    {body}</html>"""


def _binding(receipts, evidence):
    from hashlib import sha256

    # Preserve observation order: E1 means the first label for this exact prefix.
    data = [
        [(q["ref"], q["digest"], q["at"]) for q in receipts],
        list(evidence.items()),
    ]
    return sha256(json.dumps(data, separators=(",", ":")).encode()).hexdigest()


def guidance(report, results, *, local=False):
    """Retain only a validated observation selection per role. No provider text."""
    evidence = local_observations(report) if local else observations(report)
    selected = {}
    for result in results:
        if result["status"] != "review":
            continue
        role = result["role"]
        if role not in FOCUS or role in selected:
            raise ValueError("ambiguous specialist selection")
        data = opinion(
            {
                "finish_reason": "stop",
                "message": {"content": json.dumps(result["opinion"])},
            },
            list(evidence),
        )
        prior = result.get("prior")
        if prior and (
            len(prior) != 2
            or selected.get(prior[0]) != prior[1]
            or data["reference"] != prior[1]
        ):
            raise ValueError("unbound handoff")
        selected[role] = data["reference"]
    if not selected:
        raise ValueError("no usable specialist selections")
    return dict(
        size=len(report["receipts"]),
        binding=_binding(report["receipts"], evidence),
        selected=selected,
    )


def check_priorities(packet, size):
    if (
        type(packet) is not dict
        or set(packet) != {"size", "binding", "selected"}
        or type(packet["size"]) is not int
        or not 1 <= packet["size"] <= size
        or type(packet["selected"]) is not dict
        or not packet["selected"]
        or not set(packet["selected"]) <= set(FOCUS)
    ):
        raise ValueError("invalid review priorities")
    if (
        type(packet["binding"]) is not str
        or not re.fullmatch(r"[a-f0-9]{64}", packet["binding"])
        or any(
            type(ref) is not str or not re.fullmatch(r"E[1-9][0-9]?", ref)
            for ref in packet["selected"].values()
        )
    ):
        raise ValueError("invalid selection")


def restore_focus(packet, receipts, blocked):
    """Resolve reference numbers only after replaying the same verified prefix."""
    from gabriel.identity.hunt_session import replay

    check_priorities(packet, len(receipts))
    prefix = receipts[: packet["size"]]
    report = replay(prefix, blocked)
    # Older archives were bound to the smaller observation vocabulary.
    # Never resolve a new reference under an older binding.
    local = packet["binding"] == _binding(prefix, local_observations(report))
    if not local and packet["binding"] != _binding(prefix, observations(report)):
        raise ValueError("review scope changed")
    refs = observation_rows(report, local=local)
    if any(type(v) is not str or v not in refs for v in packet["selected"].values()):
        raise ValueError("unknown observation")
    return {role: refs[ref] for role, ref in packet["selected"].items()}


def observation_rows(report, *, local=False):
    """Resolve verified observations to exact evidence rows for routing."""
    prefix = report["receipts"]
    evidence = local_observations(report) if local else observations(report)
    rows_by_label = {label: set(rows) for label, rows in evidence.items()}
    for q in prefix:
        if q["stage"] == "inventory":
            for field, description in FIELDS.items():
                label = f"{description} present in sample"
                if label in rows_by_label:
                    rows_by_label[label].update(
                        f"{q['ref']} row {i}"
                        for i, row in enumerate(q["rows"], 1)
                        if row.get(field)
                    )
    for check in report["challenges"]:
        label = CHECKS.get(check["name"])
        if label in rows_by_label:
            rows_by_label[label].update(
                ref
                for path in check["links"]
                for ref in path
                if isinstance(ref, str) and re.fullmatch(r"Q[0-9]+ row [0-9]+", ref)
            )
    refs = {f"E{i}": rows for i, rows in enumerate(rows_by_label.values(), 1)}
    return refs


def supporting_roles(focus, target):
    # Never use receipt-level overlap as a row match. A broad timing check
    # legitimately covers a table, but does not identify an individual row.
    rows = set(target.get("path", ())) | set(target.get("coverage", ()))
    if target.get("source"):
        rows.add(target["source"])
    return sorted(role for role, refs in focus.items() if refs.intersection(rows))
