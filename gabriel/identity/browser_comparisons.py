"""Compare typed claims in retained views without granting new browser access."""
from collections import defaultdict
from hashlib import sha256
import json
import re


def table_claim(case, kind, data, row, keys):
    """Use identifiers from one row only. A shared host alone is insufficient."""
    if "host" not in keys:
        return None
    if kind == "coverage":
        source = row["source"]
        if source in {
            "null",
            "unknown",
            "missing",
            "redacted",
            "none",
            "default",
            "undefined",
        }:
            return None
        if not re.fullmatch(r"[a-z0-9][a-z0-9 ._-]{1,95}", source):
            return None
        channel = sha256((case + "|source|" + source).encode()).digest()
        return "telemetry_health", (keys["host"], channel), data["state"]
    if kind == "identity" and data["event"] in {"privilege_grant", "mfa_disabled"}:
        ids = [name for name in ("incident", "alert_id") if name in row]
        if ids and all(name in keys for name in ids):
            return (
                "identity_access",
                (keys["host"], data["event"], *(keys[name] for name in ids)),
                data["authorized"],
            )
    return None


def _claims(sample):
    yield from sample.get("comparison_claims", ())
    for fact in sample["facts"]:
        # Never treat the local capture receipt as proof of source custody.
        if fact["type"] == "forensic_artifact" and fact["data"]["state"] == "present":
            data = fact["data"]
            digest = data["artifact_digest"]
            if re.fullmatch("[a-f0-9]{64}", digest) and len(set(digest)) > 1:
                yield "dfir_evidence", (data["artifact_kind"], digest), (
                    data["integrity"],
                    data["custody"],
                )


def _interpret(role, values):
    if role == "identity_access":
        if {"yes", "no"} <= values:
            return (
                "disputed",
                "Approval reports disagree for the same host, reference and change type. Verify the exact change and approver.",
            )
        if "no" in values:
            return (
                "concern",
                "One record reports denial while another lacks approval information. Verify the change record promptly.",
            )
        return (
            "lead",
            "One record reports approval while another lacks confirmation. Compare the actor, time and scope before relying on approval.",
        )
    if role == "telemetry_health":
        if "available" in values:
            return (
                "disputed",
                "The same host and log source have different availability reports. Compare the collection windows before relying on either.",
            )
        return (
            "concern",
            "Missing and stale reports concern the same host and log source. Verify sensor delivery and the affected interval.",
        )
    integrity, custody = map(set, zip(*values))
    if {"match", "mismatch"} <= integrity or {"complete", "gap"} <= custody:
        return (
            "disputed",
            "Custody or integrity reports disagree for the same artifact digest. Check the original acquisition records.",
        )
    if "mismatch" in integrity or "gap" in custody:
        return (
            "concern",
            "A record reports a custody gap or integrity mismatch for the same artifact digest. Preserve both records for review.",
        )
    return (
        "lead",
        "Records for the same artifact digest differ in completeness. Verify provenance before relying on the copy.",
    )


def _witnesses(variants):
    # Group mirrored reports. A copy of something already cited is not
    # additional evidence, even if it appears on another tab.
    return sorted(sorted(group) for group in {frozenset(v) for v in variants})


def _anchors(rows, tabs):
    # Choose by arrival, then present in canonical or chronological order.
    # Appending a new observation must not replace the original question.
    indices = defaultdict(list)
    for idx, (_, refs) in enumerate(rows):
        for ref in refs:
            indices[ref].append(idx)
    unique = {ref: ids[0] for ref, ids in indices.items() if len(ids) == 1}
    labels = {ref: rows[i][0] for ref, i in unique.items()}
    seen = []
    for ref in tabs:
        if ref not in unique:
            continue
        for prior in seen:
            if tabs[prior] != tabs[ref] and labels[prior] != labels[ref]:
                refs = sorted([prior, ref], key=unique.get)
                return dict(
                    pair=dict(observations=[labels[r] for r in refs], evidence=refs),
                    observations=labels,
                )
        seen.append(ref)
    return dict(pair=None, observations={})


def _binding(observations, sources, positions):
    payload = json.dumps([observations, sources, positions], sort_keys=True)
    return sha256(payload.encode()).hexdigest()


def path_choices(questions):
    """Keep a closed choice tied to both observations, without the model prose."""
    from gabriel.identity.device_inquiries import (
        PATH_FIELDS,
        PATH_PERMISSIONS,
        path_answer,
    )

    choices = {}
    for q in questions:
        if "observation_evidence" not in q:
            continue
        pair = q["observations"]
        for state, permission in PATH_PERMISSIONS.items():
            if pair[1] != permission:
                continue
            for code in PATH_FIELDS:
                answer = path_answer(pair, dict(permission=state, comparison=code))
                if (
                    answer["question"] == q["step"]
                    and answer["recipient"] == q["recipient"]
                ):
                    key = _binding(
                        pair, q["observation_evidence"], q["transfer_positions"]
                    )
                    choices[key] = code
    return choices


def replay_choices(groups, samples):
    # Recompute against the final retained records. A replaced source,
    # changed permission or ambiguous trace invalidates the original question.
    saved = {}
    for sample in samples:
        decision = (sample.get("routing") or {}).get("supervision", {})
        choices = decision.get("path_choices")
        if isinstance(choices, dict):
            saved.update(choices)
    if not saved:
        return
    from gabriel.identity.device_inquiries import (
        PATH_MATCH,
        PATH_PERMISSIONS,
        path_answer,
    )

    for group in groups:
        lead = group.get("trace_lead")
        if not lead or group["state"] != "reported_delivery":
            continue
        pair = [PATH_MATCH, PATH_PERMISSIONS[group["authority"]]]
        sources = [lead["evidence"], group["evidence"]]
        key = _binding(pair, sources, group.get("positions", {}))
        code = saved.get(key)
        answer = path_answer(pair, dict(permission=group["authority"], comparison=code))
        if not answer:
            continue
        check = next(
            (c for c in group.get("field_checks", ()) if c["comparison"] == code), None
        )
        if check and check["state"] == "field_match":
            continue
        group["open_comparison"] = dict(
            comparison=code,
            owner=answer["recipient"],
            question=answer["question"],
            evidence=list(
                dict.fromkeys(
                    sources[0] + sources[1] + (check["evidence"] if check else [])
                )
            ),
        )


def path_result(q, report):
    """Bind a specialist question to its current transfer, including shared pages."""
    if "observation_evidence" not in q:
        return None
    from gabriel.identity.device_inquiries import (
        PATH_MATCH,
        PATH_PERMISSIONS,
        path_answer,
    )

    matches = []
    for group in report.get("deliveries", ()):
        lead = group.get("trace_lead")
        if not lead or group.get("positions", {}) != q["transfer_positions"]:
            continue
        if [lead["evidence"], group["evidence"]] != q["observation_evidence"]:
            continue
        pair = [PATH_MATCH, PATH_PERMISSIONS[group["authority"]]]
        if pair != q["observations"]:
            continue
        for check in group.get("field_checks", ()):
            answer = path_answer(
                pair,
                dict(permission=group["authority"], comparison=check["comparison"]),
            )
            if (
                answer
                and answer["question"] == q["step"]
                and check["owner"] == q["recipient"]
            ):
                matches.append(check)
    return matches[0] if len(matches) == 1 else None


def review_return(q, report, samples):
    """Classify a cited view by the original scoped claim, never just its role."""
    if "observation_evidence" in q:
        result = path_result(q, report)
        if result and q["returned"] in result["returned"]:
            return dict(
                state=result["state"],
                observation=result["summary"],
                evidence=result["evidence"],
            )
        return dict(state="repeated" if q["returned"] in q["evidence"] else "unlinked")
    matches = [
        item
        for item in report["comparisons"]
        if item["owner"] == q["recipient"]
        and item["pair"] == dict(evidence=q["evidence"], observations=q["observations"])
    ]
    if len(matches) != 1 or report["comparisons_omitted"]:
        return dict(state="ambiguous")
    item = matches[0]
    ref = q["returned"]
    if ref not in item["evidence"]:
        return dict(state="unlinked")
    label = item["observations"].get(ref)
    if not label:
        return dict(state="ambiguous")
    for sample in samples:
        previous = sample["evidence"]
        if previous == ref:
            break
        if any(ref in group and previous in group for group in item["variants"]):
            return dict(state="repeated")
    if not q["checks"]:
        return dict(state="uncited")
    if item["owner"] == "incident_scoping" and item["state"] == "disputed":
        return dict(state="conflict", observation=label)
    return dict(state="additional", observation=label)


def _label(role, key, value):
    if role == "identity_access":
        kind = "privilege grant" if key[1] == "privilege_grant" else "MFA disabling"
        return f"Approval for {kind} {value}"
    if role == "telemetry_health":
        return "Sensor delivery " + value
    return f"Artifact integrity {value[0]} custody {value[1]}"


def compare(samples, sequences):
    tabs = {s["evidence"]: s["tab"] for s in samples}
    groups = defaultdict(dict)
    for sample in samples:
        for role, key, value in _claims(sample):
            groups[role, key].setdefault(sample["evidence"], (sample["tab"], set()))[
                1
            ].add(value)
    comparisons = []
    for (role, key), records in groups.items():
        if len({tab for tab, _ in records.values()}) < 2:
            continue
        values = set().union(*(v for _, v in records.values()))
        if len(values) < 2:
            continue
        state, summary = _interpret(role, values)
        rows = [
            (
                _label(role, key, v),
                {ref for ref, (_, states) in records.items() if v in states},
            )
            for v in sorted(values)
        ]
        comparisons.append(
            dict(
                owner=role,
                state=state,
                summary=summary,
                evidence=list(records),
                variants=_witnesses([refs for _, refs in rows]),
                **_anchors(rows, tabs),
            )
        )
    for group in sequences:
        if group.get("single_tab"):
            # One table can suggest an order but cannot corroborate itself.
            continue
        if group["binding"] in {"trace identifier", "logon identifier"}:
            rows = [
                (f"Session event {kind} {outcome}", refs)
                for kind, outcome, refs in group.pop("witnesses")
            ]
            state = "disputed" if group["state"] == "disputed" else "lead"
            comparisons.append(
                dict(
                    owner="incident_scoping",
                    state=state,
                    summary="Shared " + group["binding"] + ". " + group["detail"],
                    evidence=group["evidence"],
                    variants=_witnesses([refs for _, refs in rows]),
                    **_anchors(rows, tabs),
                )
            )
    return sorted(
        comparisons,
        key=lambda item: ("disputed", "concern", "lead").index(item["state"]),
    )


MISSING = {
    "identity_access": "Find another approval record for the same host, change type and incident or alert ID.",
    "telemetry_health": "Compare another collection record for the same host and named log source.",
    "incident_scoping": "Find a timestamped event for the same host and trace or logon identifier.",
    "dfir_evidence": "Compare custody and integrity records for the same artifact type and digest.",
}


def assess(questions, comparisons, samples, omitted=0):
    """Keep previously collected context separate from later navigation receipts."""
    tabs = {s["evidence"]: s["tab"] for s in samples}
    results = []
    for question in questions:
        refs = question["evidence"]
        related = [
            item
            for item in comparisons
            if item["owner"] == question["recipient"] and refs[-1] in item["evidence"]
        ]
        matches = [
            item
            for item in related
            if any(
                set(group).isdisjoint(refs)
                and any(tabs[ref] != tabs[refs[-1]] for ref in group)
                for group in item["variants"]
            )
        ]
        # A page can contain several subjects. Never pick one conveniently.
        if omitted:
            results.append(
                dict(
                    state="unresolved",
                    evidence=[],
                    summary="Some comparisons were omitted. Check the source records.",
                )
            )
        elif len(related) == 1 and len(matches) == 1:
            item = matches[0]
            results.append(
                dict(
                    state=item["state"],
                    summary=item["summary"],
                    evidence=item["evidence"],
                )
            )
        else:
            if len(related) > 1:
                reason = "Multiple comparisons fit this view. Verify the subject."
            elif related:
                reason = "Only previously cited or same-tab observations match. Seek a distinct record."
            else:
                reason = MISSING[question["recipient"]]
            results.append(dict(state="unresolved", evidence=[], summary=reason))
    return results
