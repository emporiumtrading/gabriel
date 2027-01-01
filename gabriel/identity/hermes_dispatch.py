"""Bounded, local-only role selection. The worker cannot supply a tool or URL."""
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import time
import subprocess
from uuid import uuid4
from gabriel.identity import operation_review, browser_timing, browser_traces, browser_delivery, field_review, token_review

ROLES = frozenset(
    "telemetry_health alert_triage incident_scoping threat_intelligence threat_hunting dfir_evidence detection_engineering exposure_vulnerability identity_access cloud_supply_chain response_remediation recovery_learning malware_memory_exploit".split()
)


OUTCOMES = frozenset(
    role + " " + state
    for role in ROLES
    for state in (
        "additional",
        "field_match",
        "repeated",
        "unlinked",
        "uncited",
        "ambiguous",
        "conflict",
    )
    if state not in {"field_match", "conflict"}
    or role in {"telemetry_health", "identity_access", "incident_scoping", "dfir_evidence"}
)


def feedback(followups):
    # Role and review status only. Pending and superseded pages carry no vote.
    return sorted(
        {
            q["recipient"] + " " + q["return_review"]["state"]
            for q in followups
            if q.get("return_review")
        }
    )


TRANSFER_GUIDANCE = {
    "disputed": "Resolve inconsistent transfer records with evidence review.",
    "incomplete": "Check telemetry coverage for incomplete transfer records.",
    "interrupted": "Look for independent evidence of retries after a reported interruption.",
    "unconfirmed": "Seek a separate sender or receipt record before assessing delivery.",
    "reported_delivery": "Check authorization and scope of reported delivery. Verify source independence.",
}


# Sorted categories avoid leaking row counts, identifiers or source order.
TRANSFER_OBSERVATIONS = {
    **{k: v for k, v in TRANSFER_GUIDANCE.items() if k != "reported_delivery"},
    "approved": "Sender and recipient agree. Permission reported. Establish incident boundaries by comparing affected systems, recipients and transfer times against the approved scope.",
    "denied": "Sender and recipient report delivery despite an explicit denial. Assess alert urgency, actionability and immediate escalation for this unauthorized activity before routine checks.",
    "unknown": "Sender and recipient agree. The matching permission record is missing. Check grants and authorization records.",
}


def transfer_context(deliveries, evidence):
    return sorted({
        group["authority"] if group["state"] == "reported_delivery" else group["state"]
        for group in deliveries if evidence in group["evidence"]
    })


def transfer_prompt(options, observations):
    from gabriel.identity.role_lessons import referral_prompt
    # Present routine questions before urgent ones, independent of table order.
    order = ("approved", "unknown", "unconfirmed", "interrupted", "incomplete", "disputed", "denied")
    facts = " ".join(TRANSFER_OBSERVATIONS[key] for key in order if key in observations)
    if len(observations) > 1 and "denied" in observations:
        facts += (" Decisions concern separate transfers. A missing or approved permission elsewhere"
                  " cannot cancel an explicit denial. If delivery despite denial is reported,"
                  " assess the alert urgency and escalation first.")
    return referral_prompt(options, (
        "Different transfers may have different outcomes. Prioritize escalation of a denied delivery, "
        "then reconcile conflicting records, then check missing authorization before routine scope review. "
        "Choose the most urgent outstanding check from these observations: " + facts.rstrip(".")
    ))


@lru_cache(maxsize=1)
def catalog_checks():
    # The local supervisor also runs outside the service image. Read only the
    # packaged skill registry here, without importing database dependencies.
    rows = json.loads(Path(__file__).with_name("skill_roadmap.json").read_bytes())["skills"]
    return {row["accepted_implementation"].split(":")[-1]: row["owner_specialist"]
            for row in rows if row["owner_specialist"] in ROLES}


def cited_checks(report, evidence):
    return sorted({check["name"] for owner, role in report["roles"].items()
                   for check in role["additional_skills"]
                   if check["executed"] and evidence in check["evidence"]
                   and check["name"] != "audit_provenance" and catalog_checks().get(check["name"]) == owner})


# Only enumerated result categories can reach routing. Never forward the
# underlying findings, free text, identifiers, source references or counts.
STATUS_LABELS = {
    "reported_integrity_mismatch": "reported artifact integrity mismatch",
    "reported_custody_gap": "reported custody gap",
    "reported_source_missing": "reported missing artifact source",
    "reported_assertions_conflict_unresolved": "disagreement between artifact reports",
    "reported_control_gap": "reported control gap",
    "reported_posture_gap": "reported posture gap",
    "reported_write_exposure": "reported storage write exposure",
    "readiness_evidence_incomplete": "incomplete recovery readiness evidence",
    "reported_check_failed": "reported failed recovery check",
    "conflicting_assertions": "conflicting source assertions",
    "conflicting_observations": "conflicting observations",
    "expired_assertion": "expired intelligence assertion",
    "stale_observation": "stale observation",
    "reported_unauthorized_activity": "reported unauthorized activity",
    "reported_activity_authority_unknown": "activity authorization unresolved",
    "unauthorized_source_assertion": "source use reported unauthorized",
}


def routing_metrics(result):
    metrics = {k: v for k, v in result.items() if type(v) is int and k.endswith("_count")}
    # The catalog counts all unresolved rows. Route unknown states and
    # empty counts to verification separately from positively reported opens.
    severe = "reported_unresolved_high_or_critical_count"
    if severe in metrics:
        metrics[severe] -= metrics.get("reported_uncertain_severe_count", 0)
    for field in ("status_counts", "path_status_counts"):
        counts = result.get(field, {})
        for status, count in counts.items():
            if type(count) is not int or count <= 0:
                continue
            if status in STATUS_LABELS:
                metrics[status + "_count"] = count
            if status in {"source_integrity_unverified", "source_verification_unavailable"}:
                metrics["verification_incomplete"] = 1
    if result["status"] in {"case_verification_unavailable", "incomplete_local_verification"}:
        metrics["verification_incomplete"] = 1
    return metrics


SIGNALS = {
    "check_backfill": "later sensor window reported healthy after an exception",
    "check_disposition": "later resolution reported for a similar high severity alert",
    "check_measurement_conflict": "conflicting readings at the same reported time",
    **{status + "_count": label for status, label in STATUS_LABELS.items()},
    "reported_unresolved_high_or_critical_count": "unresolved high severity alert",
    "reported_uncertain_severe_count": "uncertain summary with unknown status or zero count",
    "reported_adverse_state_count": "degraded telemetry source health",
    "reported_outside_tolerance_count": "source outside tolerance",
    "reported_false_negative_count": "missed positive test",
    "conflicting_trial_count": "conflicting trial outcomes",
    "incomplete_check_count": "incomplete response check",
    "enabled_unused_90_day_count": "enabled dormant account",
    "unverified_clock_count": "unverified clock",
    "verification_incomplete": "incomplete source verification",
}


def check_signals(report, names, evidence):
    # Do not ascribe a case-wide metric to the most recent page.
    return {check["name"]: sorted(key for key in SIGNALS if check["metrics"].get(key, 0) > 0)
            for role, result in report["roles"].items() for check in result["additional_skills"]
            if check["name"] in names and catalog_checks()[check["name"]] == role
            and check["executed"] and check["evidence"] == [evidence]}


def bind_checks(packet, names, report, evidence):
    owners = catalog_checks()
    packet["options"] = sorted({owners[name] for name in names})
    signals = check_signals(report, names, evidence)
    packet.update(cited_checks=names, check_signals=signals)
    # Keep every eligible specialist and issue in a crowded view. Use
    # role-level summaries when named checks would exceed the local frame.
    if len(names) > len(ROLES) or len(json.dumps(packet).encode()) > 4096:
        packet.pop("cited_checks")
        packet.pop("check_signals")
        packet["role_signals"] = {
            role: sorted({code for name, codes in signals.items() if owners[name] == role for code in codes})
            for role in packet["options"]
        }


def valid_signals(group):
    return (type(group) is list and len(group) <= len(SIGNALS)
            and all(type(code) is str and code in SIGNALS for code in group)
            and group == sorted(set(group)))


def review_decision(root, packet, cancelled):
    """Prioritize only current issue owners without discarding the other destinations."""
    validated(packet)
    owners = catalog_checks()
    active = {role for role, codes in packet.get("role_signals", {}).items() if codes}
    active.update(owners[name] for name, codes in packet.get("check_signals", {}).items() if codes)
    if cancelled():
        return None, None
    if len(packet["options"]) == 1:
        return packet["options"][0], "registered owner"
    if len(active) == 1:
        return next(iter(active)), "sole reporting specialist"
    query = packet
    if active:
        query = dict(packet, options=sorted(active))
        if "role_signals" in packet:
            query["role_signals"] = {role: packet["role_signals"][role] for role in query["options"]}
        else:
            query["cited_checks"] = [name for name in packet["cited_checks"] if owners[name] in active]
            query["check_signals"] = {name: codes for name, codes in packet["check_signals"].items()
                                      if owners[name] in active}
    lead = request(root, query, cancelled)
    if cancelled() or lead not in query["options"]:
        return None, None
    return lead, "local model priority"


def check_prompt(options, packet):
    from gabriel.identity.role_lessons import describe

    grouped = packet.get("role_signals")
    if grouped is None:
        owners = catalog_checks()
        grouped = {role: sorted({code for name, codes in packet["check_signals"].items()
                                 if owners[name] == role for code in codes}) for role in options}
    issues = [role.replace("_", " ") + " reports " + ", ".join(SIGNALS[key] for key in grouped[role])
              for role in options if grouped[role]]
    intro = "Choose a lead for a read-only evidence review. "
    if (any("reported_uncertain_severe_count" in codes for codes in grouped.values())
            and not any("reported_unresolved_high_or_critical_count" in codes for codes in grouped.values())):
        return (intro + "Assign follow-up to the specialist who reported the finding. "
                "The current task is to investigate any reported unauthorized activity first. "
                "If there is none, verify uncertain counts before stale observations. "
                "Current findings: " + "; ".join(issues)
                + ". Which specialist should investigate first?")
    if issues:
        return (intro + "Assign follow-up to the specialist who reported the finding. "
                "If several specialists raised issues, triage an unresolved high severity alert first. "
                "Otherwise prioritize reported unauthorized activity over expired or stale leads. "
                "Other issues remain open for review. "
                "A report alone does not establish compromise. Current findings: "
                + "; ".join(issues) + ". Select the first priority for triage.")
    duties = "; ".join(describe(role) + " checked " + ", ".join(
        name.replace("_", " ") for name in packet["cited_checks"] if owners[name] == role
    ) for role in options) if "cited_checks" in packet else "; ".join(map(describe, options))
    return (intro + "No specific issue was supplied. Check names do not establish outcomes. "
            "Choose a verification step based on these duties: " + duties)


BASIC_ROUTE = frozenset({"options", "gaps", "prior", "last", "conflict"})


def with_preference(packet, preferred):
    """Only a tie between observed choices can receive historical guidance."""
    if (not preferred or packet["conflict"] or not packet["last"]
            or packet.keys() - BASIC_ROUTE or len(packet["options"]) < 2
            or preferred not in packet["options"] or preferred in packet["last"]):
        return packet
    return dict(packet, reviewed_preference=preferred)


def route_context(options, packet):
    from gabriel.identity.role_lessons import SKILL_INPUTS
    if packet.keys() - BASIC_ROUTE - {"reviewed_preference", "pending"}:
        return ""
    skills = "; ".join(r.replace("_", " ") + " checks " +
                        SKILL_INPUTS[r][0].replace("_", " ") for r in options)
    help_text = ". Available read-only checks by specialist: " + skills + "."
    if "reviewed_preference" in packet:
        help_text += (" An approved routing preference suggests " +
                      packet["reviewed_preference"].replace("_", " ") +
                      " only for a tie. It is not evidence or authorization. "
                      "Prefer current evidence and gaps.")
    return help_text


def validated(packet):
    if type(packet) is dict and set(packet) == {"peer_comparison"}:
        context = packet["peer_comparison"]
        if type(context) is not str or context not in field_review.PEER_CONTEXT:
            raise ValueError("Invalid peer comparison")
        return packet
    if type(packet) is dict and set(packet) == {"operation_observation"}:
        code = packet["operation_observation"]
        if type(code) is not str or code not in operation_review.OBSERVATIONS:
            raise ValueError("Invalid operation observation")
        return packet
    if type(packet) is dict and set(packet) == {"identity_observation"}:
        token_review.validate(packet["identity_observation"])
        return packet
    if type(packet) is dict and set(packet) == {"disposition"}:
        browser_delivery.validate_observations(packet["disposition"])
        return packet
    if (
        type(packet) is dict
        and "trace_state" in packet
        and (
            type(packet["trace_state"]) is not str
            or packet["trace_state"] not in browser_traces.GUIDANCE
        )
    ):
        raise ValueError("Unknown trace state")
    if type(packet) is dict and set(packet) == {"revise", "original", "band"}:
        browser_timing.revision_options(
            packet["revise"], packet["original"], packet["band"]
        )
        return packet
    if type(packet) is dict and set(packet) == {"design", "pairs"}:
        browser_timing.validate_pairs(packet["design"], packet["pairs"])
        return packet
    if (
        type(packet) is dict
        and "timing" in packet
        and (
            type(packet["timing"]) is not str
            or packet["timing"] not in browser_timing.GUIDANCE
        )
    ):
        raise ValueError("Unknown timing result")
    if type(packet) is not dict or set(packet) - {
        "reviewed_preference",
        "pending",
        "outcome_change",
        "resume_check",
        "question",
        "mapping",
        "peer_check",
        "token_review",
        "linked_use",
        "returns",
        "transfer",
        "transfer_context",
        "cited_checks",
        "check_signals",
        "role_signals",
        "trace_state",
        "timing",
        "evidence_only",
    } != {
        "options",
        "gaps",
        "prior",
        "last",
        "conflict",
    }:
        raise ValueError("Invalid delegation")
    for key in ("options", "gaps", "prior", "last", "pending"):
        group = packet.get(key, [])
        if (
            type(group) is not list
            or len(group) > len(ROLES)
            or any(type(x) is not str or x not in ROLES for x in group)
            or len(set(group)) != len(group)
        ):
            raise ValueError("Unknown role")
    if (
        not set(packet.get("pending", [])).issubset(packet["options"])
        or not packet["options"]
        or len(packet["last"]) > 1
        or type(packet["conflict"]) is not bool
    ):
        raise ValueError("Invalid context")
    if "reviewed_preference" in packet:
        base = {k:v for k,v in packet.items() if k != "reviewed_preference"}
        if packet != with_preference(base, packet["reviewed_preference"]):
            raise ValueError("Invalid reviewed preference")
    if "role_signals" in packet:
        groups = packet["role_signals"]
        if (type(groups) is not dict or set(groups) != set(packet["options"])
                or any(not valid_signals(group) for group in groups.values()) or packet["conflict"]
                or packet.keys() - {"options", "prior", "gaps", "last", "conflict", "role_signals"}):
            raise ValueError("Invalid grouped checks")
    if "cited_checks" in packet or "check_signals" in packet:
        names = packet.get("cited_checks")
        signals = packet.get("check_signals")
        if (type(names) is not list or not 1 <= len(names) <= len(ROLES)
                or any(type(name) is not str or name not in catalog_checks() or name == "audit_provenance"
                       for name in names)
                or names != sorted(set(names)) or packet["conflict"]
                or type(signals) is not dict or not set(signals).issubset(names)
                or any(not valid_signals(group) for group in signals.values())
                or set(packet["options"]) != {catalog_checks()[name] for name in names}
                or packet.keys() - {"options", "prior", "gaps", "last", "conflict", "cited_checks", "check_signals"}):
            raise ValueError("Invalid specialist checks")
    if "outcome_change" in packet:
        from gabriel.identity.role_lessons import OUTCOME_CHECKS
        category = packet["outcome_change"]
        if (
            type(category) is not str or category not in OUTCOME_CHECKS
            or OUTCOME_CHECKS[category][0] not in packet.get("pending", ())
            or packet["conflict"]
            or packet.keys() - {"options", "prior", "gaps", "pending", "last", "conflict", "outcome_change"}
        ):
            raise ValueError("Invalid outcome comparison")
    if "question" in packet:
        from gabriel.identity.device_review import QUESTION_OWNERS

        if (
            type(packet["question"]) is not str
            or QUESTION_OWNERS.get(packet["question"]) not in packet.get("pending", ())
            or packet["conflict"]
            or packet.keys() - {"options", "prior", "gaps", "pending", "last", "conflict", "question"}
        ):
            raise ValueError("Invalid specialist question")
    if "linked_use" in packet and (
        type(packet["linked_use"]) is not str
        or packet["linked_use"] not in token_review.LINK_GUIDANCE
    ):
        raise ValueError("Invalid linked use")
    if "token_review" in packet and (
        type(packet["token_review"]) is not str
        or packet["token_review"] not in token_review.GUIDANCE
        or {"mapping","evidence_only","resume_check"}.intersection(packet)
        or not set(packet["options"]).issubset(token_review.ROUTES)
    ):
        raise ValueError("Invalid token review")
    if "peer_check" in packet:
        code = packet["peer_check"]
        if (type(code) is not str or code not in field_review.PEER_CHECKS
                or packet.keys() - {"options", "prior", "gaps", "last", "conflict", "peer_check"}
                or not set(packet["options"]).issubset(field_review.PEER_CHECKS[code][1])
                or packet["conflict"] != (code == "disputed")):
            raise ValueError("Invalid endpoint comparison")
    if "mapping" in packet:
        if (
            type(packet["mapping"]) is not str
            or packet["mapping"] not in field_review.MAPPING_GUIDANCE
            or "evidence_only" in packet
            or "resume_check" in packet
            or not set(packet["options"]).issubset(field_review.MAPPING_ROLES)
            or (packet["mapping"] == "conflict") != packet["conflict"]
        ):
            raise ValueError("Invalid field verification")
    if "resume_check" in packet:
        from gabriel.identity.device_inquiries import RESUME_CHECKS

        code = packet["resume_check"]
        if (
            type(code) is not str
            or code not in RESUME_CHECKS
            or RESUME_CHECKS[code][0] not in packet.get("pending", ())
            or packet["conflict"]
            or "evidence_only" in packet
        ):
            raise ValueError("Invalid resumed comparison")
    if packet.get("evidence_only", True) is not True:
        raise ValueError("Invalid review focus")
    if "transfer" in packet and (
        type(packet["transfer"]) is not str
        or packet["transfer"] not in TRANSFER_GUIDANCE
    ):
        raise ValueError("Invalid transfer state")
    if "transfer_context" in packet:
        items = packet["transfer_context"]
        if (type(items) is not list or not 1 <= len(items) <= len(TRANSFER_OBSERVATIONS)
                or any(type(v) is not str or v not in TRANSFER_OBSERVATIONS for v in items)
                or items != sorted(set(items))
                or ("disputed" in items and not packet["conflict"])
                or {"transfer", "resume_check", "question", "outcome_change"}.intersection(packet)):
            raise ValueError("Invalid transfer context")
    statuses = packet.get("returns", [])
    if (
        type(statuses) is not list
        or len(statuses) > len(OUTCOMES)
        or not all(type(x) is str and x in OUTCOMES for x in statuses)
        or sorted(set(statuses)) != statuses
    ):
        raise ValueError("Invalid review outcomes")
    return packet


def publish(path, value):
    temp = path.with_suffix(".tmp-" + uuid4().hex)
    try:
        with os.fdopen(
            os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
        ) as f:
            json.dump(value, f)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def read(path):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        data = f.read(4097)
        if len(data) > 4096:
            raise ValueError("Frame too large")
        return json.loads(data)


def request(root, packet, cancelled, timeout=25):
    if not root:
        return None
    nonce = uuid4().hex
    query = Path(root) / (nonce + ".request")
    reply = query.with_suffix(".reply")
    deadline = time.monotonic() + timeout
    try:
        publish(query, validated(packet))
        while not cancelled() and time.monotonic() < deadline:
            if reply.exists():
                role = read(reply)
                if "peer_comparison" in packet:
                    return role if type(role) is str and role in field_review.PEER_TESTS and not cancelled() else None
                if "operation_observation" in packet:
                    return role if type(role) is str and role in operation_review.ACTIONS and not cancelled() else None
                if "identity_observation" in packet:
                    return None if cancelled() else token_review.accepted(packet["identity_observation"], role)
                if "disposition" in packet:
                    return (
                        role
                        if type(role) is str
                        and role in browser_delivery.ACTIONS
                        and not cancelled()
                        else None
                    )
                if "revise" in packet:
                    if role is None or cancelled():
                        return None
                    if role == "unresolved":
                        return role
                    return browser_timing.validate_revision(
                        packet["revise"], packet["original"], packet["band"], role
                    )
                if "design" in packet:
                    return (
                        None
                        if cancelled()
                        else browser_timing.allowed(
                            packet["design"], packet["pairs"], role
                        )
                    )
                if role in packet["options"] and not cancelled():
                    return role
                break
            time.sleep(0.05)
    except (ValueError, OSError):
        pass
    finally:
        for path in (query, reply):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
    return None


def serve(root, supervisor, stop):
    """Serve a private, single-installation directory. Never retain cross-run history."""
    while not stop.is_set():
        while not stop.is_set():
            query = next(
                (
                    x
                    for x in Path(root).glob("*.request")
                    if re.fullmatch("[0-9a-f]{32}.request", x.name)
                ),
                None,
            )
            if query:
                break
            stop.wait(0.05)
        else:
            return
        reply = query.with_suffix(".reply")

        def check():
            if stop.is_set() or not query.exists():
                raise InterruptedError

        try:
            packet = validated(read(query))
            if "peer_comparison" in packet:
                roles = list(field_review.PEER_TESTS)
                index = supervisor.choose(["delegate " + role for role in roles],
                                          field_review.peer_prompt(packet["peer_comparison"]), check)
                check()
                if type(index) is not int or not 0 <= index < len(roles):
                    raise ValueError("Invalid peer selection")
                publish(reply, roles[index])
                while query.exists() and not stop.wait(0.05):
                    pass
                continue
            if "operation_observation" in packet:
                choice = operation_review.propose(supervisor, packet["operation_observation"], check)
                publish(reply, choice)
                while query.exists() and not stop.wait(0.05):
                    pass
                continue
            if {"design", "revise", "disposition", "identity_observation"}.intersection(packet):
                model = getattr(supervisor, "model", None)
                proposal = None
                if model and "identity_observation" in packet:
                    proposal = token_review.propose(model,packet["identity_observation"],check)
                elif model and "disposition" in packet:
                    proposal = browser_delivery.propose(
                        model, packet["disposition"], check
                    )
                elif model and "revise" in packet:
                    proposal = browser_timing.revise(
                        model,
                        packet["revise"],
                        packet["original"],
                        packet["band"],
                        check,
                    )
                elif model:
                    proposal = browser_timing.propose(
                        model, packet["design"], packet["pairs"], check
                    )
                publish(reply, proposal)
                while query.exists() and not stop.wait(0.05):
                    pass
                continue
            options = packet["options"]
            # The order of links on a console is not evidence of ownership.
            if {"question", "outcome_change", "transfer_context", "cited_checks"}.intersection(packet):
                options = sorted(options)

            def labels(key):
                if key in {"gaps", "prior"} and set(options).issubset(packet[key]):
                    return "all offered roles"
                return (
                    ", ".join(
                        x.replace("_", " ") for x in packet.get(key, []) if x in options
                    )
                    or "none"
                )

            summary = (
                "Choose a lead for a read-only evidence review. Among the offered roles, "
                + "current coverage gaps: "
                + labels("gaps")
                + ". Previous coverage gaps: "
                + labels("prior")
                + ". Last lead among these roles: "
                + labels("last")
                + ". Conflicting observations: "
                + str(packet["conflict"])
            )
            summary += route_context(options, packet)
            if packet.get("linked_use"):
                summary += ". " + token_review.LINK_GUIDANCE[packet["linked_use"]]
            if packet.get("token_review"):
                summary += ". " + token_review.GUIDANCE[packet["token_review"]]
            if packet.get("peer_check"):
                summary += ". " + field_review.PEER_CHECKS[packet["peer_check"]][0]
            if packet.get("mapping"):
                summary += ". " + field_review.MAPPING_GUIDANCE[packet["mapping"]]
            if packet.get("timing"):
                summary += ". " + browser_timing.GUIDANCE[packet["timing"]]
            if packet.get("trace_state"):
                state = packet["trace_state"]
                summary += ". " + browser_traces.GUIDANCE[state][1]
                if (set(packet) <= {"trace_state", "options", "gaps", "prior", "last", "conflict"}
                        and (not packet["conflict"] or state == "disputed")):
                    from gabriel.identity.role_lessons import referral_prompt

                    summary = referral_prompt(options, browser_traces.REVIEW_TASKS[state])
            if packet.get("transfer"):
                summary += ". " + TRANSFER_GUIDANCE[packet["transfer"]]
            if packet.get("evidence_only"):
                summary += ". Review existing evidence only. Each offered role cited the current view. There are no remaining role-specific links."
            if packet.get("returns"):
                summary += (
                    ". Specialist returns: "
                    + ", ".join(x.replace("_", " ") for x in packet["returns"])
                    + ". Check conflicts first. Field match means one reported value agrees, without proving independence. Additional means new evidence only. Repeated or unlinked returns still need another source."
                )
            if packet.get("pending"):
                summary += (
                    ". Prioritize current conflicts first. Then select the owner of an "
                    "unanswered question before filling general coverage gaps. "
                    "An open question is a routing priority only and requires fresh evidence. "
                    "Question owners among the available specialists: " + labels("pending") + "."
                )
            if "role_signals" in packet or "cited_checks" in packet:
                options = sorted(options)
                summary = check_prompt(options, packet)
            if "transfer_context" in packet:
                observations = packet["transfer_context"]
                if (not packet.keys() & {"returns", "linked_use", "mapping", "token_review", "timing", "trace_state", "evidence_only"}
                        and (not packet["conflict"] or "disputed" in observations)):
                    summary = transfer_prompt(options, observations)
                else:
                    summary += ". " + " ".join(TRANSFER_OBSERVATIONS[x] for x in observations)
            if "outcome_change" in packet:
                from gabriel.identity.role_lessons import OUTCOME_CHECKS, referral_prompt
                category = packet["outcome_change"]
                summary = referral_prompt(options, OUTCOME_CHECKS[category][1].rstrip("."))
            if "question" in packet:
                from gabriel.identity.role_lessons import referral_prompt

                summary = referral_prompt(options, packet["question"])
            if "resume_check" in packet:
                from gabriel.identity.device_inquiries import RESUME_CHECKS

                owner, source, field = RESUME_CHECKS[packet["resume_check"]]
                if packet["resume_check"] in token_review.RESUME_CHECKS:
                    task = {
                        "laterAttempts": "Search activity logs to find repeated attempts and determine whether any later attempt succeeded.",
                        "issuerPolicy": "Check when the issuer enforced the identity policy.",
                        "sourceClocks": "Check clock precision against timestamped original records.",
                        "resourceScope": "Determine the affected resource boundaries and authorized scope.",
                    }[packet["resume_check"]]
                    # Describe each specialty equally. The model must choose the owner.
                    summary += (
                        " Assign the work by the investigation objective, regardless of recent leads."
                        " Specialist duties: identity access checks issuer policy enforcement."
                        " DFIR evidence checks source clock precision and record integrity."
                        " Threat hunting searches activity logs for later attempts and outcomes."
                        " Incident scoping verifies resource boundaries and authorized scope."
                        f" Current task: {task} Which specialist performs this work?"
                    )
                else:
                    summary += f" Prior review left a specific {field} comparison open on the {source}."
                    summary += f" Prioritize {owner.replace('_', ' ')} to collect fresh evidence."
            index = supervisor.choose(
                ["delegate " + role for role in options], summary, check
            )
            check()
            publish(reply, options[index])
            while query.exists() and not stop.wait(0.05):
                pass
        except (ValueError, OSError, subprocess.SubprocessError, RuntimeError):
            if query.exists():
                publish(reply, None)
                while query.exists() and not stop.wait(0.05):
                    pass
            if (
                not stop.is_set()
                and hasattr(supervisor, "worker")
                and not supervisor.worker
            ):
                supervisor.__enter__()
        finally:
            reply.unlink(missing_ok=True)
