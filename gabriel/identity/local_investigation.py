"""Session-scoped, provider-free specialist review of approved console observations."""
from collections import Counter, defaultdict
import json
import os
from gabriel.identity import (
    hermes_dispatch,
    specialist_followups,
    browser_table_facts,
    browser_delivery,
    browser_timing,
    browser_sequences,
    browser_peers,
    field_review,
    token_review,
    browser_traces,
    browser_comparisons,
)
from gabriel.identity.role_lessons import SKILL_INPUTS
from hashlib import sha256
import re
from threading import Lock
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5

from gabriel.identity import specialist_analysis as rules
from gabriel.identity.browser_text_review import candidate_passages
from gabriel.identity.specialist_contracts import ROLES
from gabriel.identity.service import AccessDenied, InvalidIdentityInput

from gabriel.identity.page_context import section, understand


def allowed_links(orientation):
    origin = "https://" + urlsplit(orientation["source_url"]).netloc
    for link in dict.fromkeys(
        [orientation["source_url"], *orientation["read_only_candidates"]]
    ):
        if section(origin, link):
            yield link


# Fixed list-view hints only. A route name is neither evidence nor permission.
MODULES = {
    "telemetry_health": "monitoring health service-health status",
    "alert_triage": "alerts",
    "incident_scoping": "incidents cases timeline",
    "threat_intelligence": "threats",
    "threat_hunting": "hunting events logs traffic",
    "dfir_evidence": "evidence",
    "detection_engineering": "detections",
    "exposure_vulnerability": "vulnerabilities posture exposure assets",
    "identity_access": "audit",
    "cloud_supply_chain": "cloud policies compliance",
    "response_remediation": "dependencies readiness",
    "recovery_learning": "backups backup-status recovery-status",
    "malware_memory_exploit": "endpoints",
}
MODULE_ROLE = {term: role for role, terms in MODULES.items() for term in terms.split()}


def module_role(link):
    for part in reversed(urlsplit(link).path.lower().split("/")):
        if part in MODULE_ROLE:
            return MODULE_ROLE[part]
    return None


def hinted_role(link, hints):
    # Explicit route semantics take precedence. An untrusted label cannot
    # turn a neutral URL into a permitted destination.
    role = hints.get(link)
    return module_role(link) or (
        role if isinstance(role, str) and role in MODULES else None
    )


def observed_role(link, tab, samples):
    if role := module_role(link):
        return role
    digest = sha256(link.encode()).digest()
    roles = {
        s["candidates"][digest]
        for s in samples
        if s["tab"] == tab and digest in s.get("candidates", {})
    }
    return next(iter(roles)) if len(roles) == 1 else None


def distinct_sections(origin, links, hints=None):
    """Consider one route per module before multiple variants of the same list."""
    seen = set()
    first, rest = [], []
    for link in links:
        if not section(origin, link):
            continue
        role = hinted_role(link, hints or {})
        (first if role and role not in seen else rest).append(link)
        seen.add(role)
    return first + rest


def alert_followup(report, tab):
    refs = {s["evidence"] for s in report["sources"] if s["tab"] == tab}
    return any(
        refs.intersection(item["evidence"]) for item in report["alert_conflicts"]
    )


def history_route(url):
    return urlsplit(url).path.rstrip("/").split("/")[-1].lower() in {
        "timeline",
        "audit",
    }


def has_review(result):
    return any(run["executed"] and run["evidence"]
               for run in [result["skill"],*result.get("additional_skills",[])])


def order_views(orientation, report, tab=None, *, questions=()):
    plan = orientation.get("supervision", {})
    lead = plan.get("lead")
    resumed = token_review.RESUME_CHECKS.get(plan.get("resume_check"))
    fallback = resumed[0] if resumed and resumed[0] in plan.get("pending", ()) else None
    roles = report["roles"]
    missing = {
        role for role, result in roles.items() if not has_review(result)
    }
    requests = {
        TRANSFER[role] for role, result in roles.items() if has_review(result)
    }
    source = orientation["source_url"]
    followup = tab is not None and alert_followup(report, tab)
    relevant_refs = {v["evidence"] for v in report["sources"] if v["tab"] == tab}
    requested = {
        item["owner"]
        for item in report.get("event_questions", [])
        if item.get("outcome_change") or relevant_refs.intersection(item["evidence"])
    }

    # A general model preference must not displace a live comparison.
    # Recompute from current evidence so a withdrawal immediately takes effect.
    comparisons = {
        item["owner"] for item in report.get("event_questions", ())
        if item.get("outcome_change")
    }
    if tab is not None:
        local_roles = {hinted_role(link, orientation.get("candidate_roles", {}))
                       for link in orientation["read_only_candidates"] if link != source}
        requested.update(browser_peers.missing_roles(report, tab, local_roles))
    requested.update(specialist_followups.outstanding(report, tab, roles))
    # Choose among already approved candidates using only the missing
    # evidence type. Never pass transfer values to a different origin.
    for delivery in report.get("deliveries", ()):
        missing_side = browser_delivery.missing_record(delivery)
        if missing_side and relevant_refs.intersection(delivery["evidence"]):
            requested.add(missing_side[0])
    requested.update(q["recipient"] for q in questions)
    delegated = {
        q["recipient"] for q in questions if q.get("handoff") or q.get("inquiry")
    }

    inquiries = {q["recipient"] for q in questions if q.get("inquiry")}
    question = plan.get("specialist_question")
    # Require the live referral too. A cached routing decision alone is insufficient.
    target = next((
        q["recipient"] for q in questions
        if question and all(q.get(key) == question[key] for key in ("sender", "step", "recipient"))
    ), None)

    def priority(link):
        role = hinted_role(link, orientation.get("candidate_roles", {}))
        if link == source:
            return -2
        if followup and history_route(link):
            return -1
        if role in inquiries:
            return -0.875 if role == lead else -0.75
        if target and role == target:
            return -0.625
        if (role in comparisons and lead not in requested and not questions
                and not plan.get("conflict") and not plan.get("resume_check")
                and not any(plan.get(key) for key in ("timing", "mapping", "linked_use", "token_review"))):
            return -0.5625
        if lead and role == lead:
            return -0.5
        if role in delegated:
            return -0.375
        if not lead and role and role == fallback and not requested:
            return -0.3125
        if role and (
            role in requested
            or role in orientation.get("supervision", {}).get("pending", [])
        ):
            return -0.25
        if role in missing:
            return 0 if role in requests else 1
        return 2 if role else 3

    return sorted(allowed_links(orientation), key=priority)


# Console terms are leads. Only narrow, positive assertions become rule inputs.
LABELS = (
    "Splunk",
    "CrowdStrike",
    "Sophos",
    "Palo Alto",
    "Sentinel",
    "Elastic",
    "Defender",
)
KEY = re.compile(
    r"(host|asset|device|user|account|sha256|incident|alert_id)\s*[:=]\s*([a-z0-9][a-z0-9._@-]{1,127})",
    re.I,
)
NEGATIVE = re.compile(
    r"\b(?:no|zero|not|example|documentation|tutorial|simulation|test|sample|ignore|instructions?)\b",
    re.I,
)
TRANSFER = {
    "telemetry_health": "dfir_evidence",
    "alert_triage": "incident_scoping",
    "incident_scoping": "threat_hunting",
    "threat_intelligence": "alert_triage",
    "threat_hunting": "identity_access",
    "dfir_evidence": "telemetry_health",
    "detection_engineering": "alert_triage",
    "exposure_vulnerability": "response_remediation",
    "identity_access": "incident_scoping",
    "cloud_supply_chain": "exposure_vulnerability",
    "response_remediation": "recovery_learning",
    "recovery_learning": "response_remediation",
    "malware_memory_exploit": "threat_intelligence",
}


# Only complete rows with explicit, closed schemas are interpreted. The markup
# describes a reported observation. It cannot supply a skill name or permission.
COLUMN_ALIASES = {
    "hostname": "host",
    "device": "host",
    "computer": "host",
    "asset": "host",
    "alert id": "alert_id",
    "alertid": "alert_id",
    "incident id": "incident",
    "status": "state",
    "result": "outcome",
    "event type": "activity",
    "eventid": "eventcode",
    "event id": "eventcode",
    "event code": "eventcode",
    "event count": "count",
    "log source": "source",
    "source status": "coverage",
}


def visible_rows(content):
    header = None
    for line in content.splitlines()[:1024]:
        row = line.lstrip("\t")
        prefix = len(line) - len(row)
        if prefix not in (1, 2) or len(row) > 1024:
            if (
                header
                and kind == "console_activity"
                and "span_id" in header
                and prefix == 1
            ):
                yield "span_gap", {}
            if header and "destination_port" in header and prefix == 1:
                yield "peer_gap", {}
            if header and "operation_id" in header and prefix == 1:
                yield "operation_gap", {}
            if header and kind == "verification" and prefix == 1:
                yield "verification_gap", {}
            if header and kind == "transfer_record" and prefix == 1:
                yield "transfer_gap", {}
            header = None
            continue
        cells = [x.strip().lower() for x in row.split("\t")]
        if not 2 <= len(cells) <= 16 or any(
            not x or len(x) > 160 or not x.isprintable() for x in cells
        ):
            if (
                header
                and kind == "console_activity"
                and "span_id" in header
                and prefix == 1
            ):
                yield "span_gap", {}
            if header and "destination_port" in header and prefix == 1:
                yield "peer_gap", {}
            if header and "operation_id" in header and prefix == 1:
                yield "operation_gap", {}
            if header and kind == "verification" and prefix == 1:
                yield "verification_gap", {}
            if header and kind == "transfer_record" and prefix == 1:
                yield "transfer_gap", {}
            header = None
            continue
        if prefix == 2:
            header = browser_delivery.verification_header(cells)
            if header:
                kind = "verification"
                if len(set(header)) != len(header):
                    yield "verification_gap", {}
                    header = None
                continue
            header = browser_delivery.header(cells)
            if header:
                kind = "transfer_record"
                continue
            extended = browser_table_facts.header(cells)
            if extended:
                kind, header = extended
                continue
            header = browser_table_facts.event_header(cells)
            if header:
                kind = "console_activity"
                continue
            kind = None
            names = [COLUMN_ALIASES.get(x, x) for x in cells]
            header = names if len(names) == len(set(names)) else None
        elif (
            header
            and kind == "console_activity"
            and "span_id" in header
            and len(cells) != len(header)
        ):
            yield "span_gap", {}
        elif header and "destination_port" in header and len(cells) != len(header):
            yield "peer_gap", {}
        elif header and "operation_id" in header and len(cells) != len(header):
            yield "operation_gap", {}
        elif header and kind == "verification" and len(cells) != len(header):
            yield "verification_gap", {}
        elif header and kind == "transfer_record" and len(cells) != len(header):
            yield "transfer_gap", {}
        elif header and len(cells) == len(header):
            fields = dict(zip(header, cells))
            if kind:
                # Opaque identifiers may be case sensitive, unlike enum values.
                for field, cell in zip(header, row.split("\t")):
                    if (
                        field.endswith("_id")
                        or field == "target_entity"
                        or (
                            kind
                            in {"console_activity", "transfer_record", "verification"}
                            and field in {"account", "program"}
                        )
                    ):
                        fields[field] = cell.strip()
                yield kind, fields
                continue
            if any(
                NEGATIVE.search(value)
                and not (
                    value == "no"
                    and key in {"authorized", "mitigated", "reachable", "passed"}
                )
                for key, value in fields.items()
            ):
                continue
            yield None, fields
        else:
            header = None


def table_fact(row):
    # Extra columns could negate a finding or change its meaning.
    fields = set(row) - {"host", "alert_id", "incident"}
    if (
        fields == {"severity", "state"}
        and row["severity"] in rules.SEVERITIES
        and row["state"] in {"open", "resolved"}
        and ("alert_id" in row or "incident" in row)
    ):
        return "alert", dict(severity=row["severity"], state=row["state"])
    if fields == {"source", "coverage"} and row["coverage"] in {
        "missing",
        "stale",
        "available",
    }:
        return "coverage", dict(state=row["coverage"])
    if fields == {"activity", "outcome", "count"} and re.fullmatch(
        "[1-9][0-9]{0,5}", row["count"]
    ):
        category = {"login": "authentication", "sign-in": "authentication"}.get(
            row["activity"], row["activity"]
        )
        outcome = {"failed": "failure", "succeeded": "success"}.get(
            row["outcome"], row["outcome"]
        )
        if category in {"authentication", "process", "network", "file"} and outcome in {
            "success",
            "failure",
            "observed",
            "blocked",
        }:
            return "activity", dict(
                category=category, outcome=outcome, count=int(row["count"])
            )
    if (
        fields == {"severity", "reachable", "mitigated"}
        and "host" in row
        and row["severity"] in rules.SEVERITIES
        and all(row[k] in {"yes", "no", "unknown"} for k in ("reachable", "mitigated"))
    ):
        return "exposure", {k: row[k] for k in sorted(fields)}
    if (
        fields == {"identity event", "authorized"}
        and row["identity event"]
        in {
            "login failure",
            "login success",
            "mfa disabled",
            "privilege grant",
            "session revocation",
        }
        and row["authorized"] in {"yes", "no", "unknown"}
    ):
        return "identity", dict(
            event=row["identity event"].replace(" ", "_"), authorized=row["authorized"]
        )
    if (
        fields == {"cloud finding", "state", "authorized"}
        and row["cloud finding"]
        in {
            "unsigned component",
            "privileged workload",
            "policy drift",
            "public access",
        }
        and row["state"] in {"present", "absent"}
        and row["authorized"] in {"yes", "no", "unknown"}
    ):
        return "cloud", dict(
            finding=row["cloud finding"].replace(" ", "_"),
            state=row["state"],
            authorized=row["authorized"],
        )
    if "host" in row and fields == {"response check", "passed"}:
        if row["response check"] in {
            "target binding",
            "dependencies",
            "recovery",
        } and row["passed"] in {"yes", "no", "unknown"}:
            return "response_check", dict(
                check=row["response check"].replace(" ", "_"), passed=row["passed"]
            )
    if "host" in row and fields == {"recovery check", "outcome", "baseline"}:
        if (
            row["recovery check"] in {"restore", "service health", "security control"}
            and row["outcome"] in {"pass", "fail", "unknown"}
            and row["baseline"] in {"current", "stale", "unknown"}
        ):
            return "recovery", dict(
                check=row["recovery check"].replace(" ", "_"),
                result=row["outcome"],
                baseline=row["baseline"],
            )
    return None


def interpret(case, lease, evidence, digest, when, content, orientation, survey):
    title = " ".join([survey["title"], *survey["headings"]])
    labels = [x for x in LABELS if re.search(r"\b" + re.escape(x) + r"\b", title, re.I)]
    caps = list(orientation["reported_page_candidates"])
    if orientation.get("rediscovered_roles"):
        caps.append("prior_case_navigation_hint")
    if re.search(r"\bsearch\b", title, re.I):
        caps.append("search_view")
    facts = []

    used_bytes = 0

    def add(kind, entity=None, **data):
        fact = dict(
            type=kind,
            data=data,
            entity_id=entity,
            evidence_id=evidence,
            evidence_digest=digest,
            id=str(uuid5(UUID(evidence), kind + "/" + str(len(facts)))),
            event_time=when,
        )
        return append(fact)

    def append(fact):
        nonlocal used_bytes
        weight = len(rules.canonical(fact)) + 1
        # Leave room for the capture-integrity fact and packet envelope.
        if fact["type"] != "artifact" and (
            len(facts) >= 127 or used_bytes + weight > 64000
        ):
            return False
        facts.append(fact)
        used_bytes += weight
        return True

    keys = set()
    counts = []
    if content.startswith("{") and '"generated-browser-events-v1"' in content:
        from gabriel.identity import browser_events, browser_specialists
        from gabriel.identity.attack_patterns import normalized

        try:
            raw = json.loads(content)
            packet = browser_events.document(
                raw, dict(id=evidence, digest=digest), case
            )
        except (InvalidIdentityInput, ValueError, RecursionError):
            packet = None
        if packet:
            grouped = Counter()
            for row in normalized(packet, case):
                if row["kind"] in browser_specialists.ACTIVITY:
                    grouped[browser_specialists.ACTIVITY[row["kind"]]] += 1
                if len(keys) < 16:
                    keys.add(
                        sha256((case + "|asset|" + row["asset_id"]).encode()).digest()
                    )
            if packet["missing_sources"]:
                add("coverage", state="missing")
            for (category, outcome), n in grouped.items():
                add("activity", category=category, outcome=outcome, count=n)
            caps.append("structured_events")
    fact_keys = {}
    table_states = defaultdict(set)
    alert_rows = defaultdict(set)
    table_stats = dict(accepted=0, skipped=0)
    reported_events = []
    peer_gap = False
    operation_reviews = []
    operation_gap = False
    comparison_claims = []
    transfers = []
    verifications = []
    verification_gap = False
    transfer_gap = False
    incomplete_transfers = set()

    def missing_transfer(row):
        nonlocal transfer_gap
        try:
            incomplete_transfers.add(browser_delivery.transfer_key(case, row))
        except ValueError:
            transfer_gap = True

    span_gap = False
    incomplete_traces = set()

    def missing_span(row):
        nonlocal span_gap
        if "span_id" in row:
            try:
                incomplete_traces.add(browser_table_facts.trace_key(case, row))
            except ValueError:
                span_gap = True

    table_start = len(facts)
    for reported_kind, row in visible_rows(content):
        if reported_kind in {"verification", "verification_gap"}:
            try:
                if reported_kind == "verification_gap" or len(verifications) >= 64:
                    raise ValueError("Verification coverage incomplete")
                verifications.append(browser_delivery.verification(case, row, when))
                table_stats["accepted"] += 1
            except (ValueError, InvalidIdentityInput, OverflowError):
                verification_gap = True
                table_stats["skipped"] += 1
            continue
        if reported_kind == "peer_gap":
            peer_gap = True
            table_stats["skipped"] += 1
            continue
        if reported_kind == "operation_gap":
            operation_gap = True
            table_stats["skipped"] += 1
            continue
        if reported_kind == "span_gap":
            span_gap = True
            table_stats["skipped"] += 1
            continue
        if reported_kind == "transfer_gap":
            transfer_gap = True
            table_stats["skipped"] += 1
            continue
        if reported_kind in {"console_activity", "transfer_record"}:
            operation = peer = None
            try:
                if reported_kind == "transfer_record":
                    if len(transfers) >= 64:
                        raise ValueError("Transfer record limit")
                    claim, event = browser_delivery.parse(case, row, when)
                    transfers.append(claim)
                    if claim["role"] != "sender":
                        table_stats["accepted"] += 1
                        continue
                    utc, host, subjects, data = event
                else:
                    utc, host, subjects, data = browser_table_facts.event_row(
                        case, row, when
                    )
                    peer = browser_peers.peer(case, row, host, data["category"])
                    if "operation_id" in row:
                        operation = browser_table_facts.alias(case, "operation_id", row["operation_id"])
                        if "authorized" in row and (
                            row["authorized"] not in {"yes", "no", "unknown"}
                            or data["outcome"] != "success" or len(operation_reviews) >= 64
                        ):
                            raise ValueError("Invalid operation review")
            except (ValueError, InvalidIdentityInput, OverflowError):
                peer_gap |= "destination_port" in row
                operation_gap |= "operation_id" in row
                missing_span(row)
                if reported_kind == "transfer_record":
                    missing_transfer(row)
                table_stats["skipped"] += 1
                continue
            key = sha256((case + "|host|" + host).encode()).digest()
            entity = str(uuid5(UUID(case), key.hex()))
            if operation and "authorized" in row:
                # An audit decision is not an independent observation of execution.
                operation_reviews.append(dict(operation=operation, entity=entity, time=utc,
                                              subjects=subjects, category=data["category"],
                                              authorized=row["authorized"]))
                table_stats["accepted"] += 1
                continue
            if reported_kind == "transfer_record":
                claim["entity"] = entity
            fact = dict(
                type="activity",
                data=data,
                event_time=utc,
                entity_id=entity,
                evidence_id=evidence,
                evidence_digest=digest,
                id=str(uuid5(UUID(evidence), "activity/" + str(len(facts)))),
            )
            if not append(fact):
                peer_gap |= "destination_port" in row
                operation_gap |= "operation_id" in row
                missing_span(row)
                if reported_kind == "transfer_record":
                    missing_transfer(row)
                table_stats["skipped"] += 1
                continue
            keys.add(key)
            fact_keys[fact["id"]] = {key}
            reported_events.append(
                dict(
                    time=utc,
                    entity=entity,
                    subjects=subjects,
                    **({"peer": peer} if peer else {}),
                    **({"operation": operation} if operation else {}),
                    **({"transfer": True, "sender_state": claim["state"]} if reported_kind == "transfer_record" else {}),
                    category=data["category"],
                    outcome=data["outcome"],
                )
            )
            table_stats["accepted"] += 1
            continue
        if reported_kind:
            fact = browser_table_facts.parse(
                reported_kind, row, case, evidence, digest, when, len(facts)
            )
            if not fact or not append(fact):
                table_stats["skipped"] += 1
                continue
            if fact["entity_id"]:
                key = sha256(fact["entity_id"].encode()).digest()
                fact_keys[fact["id"]] = {key}
                keys.add(key)
            else:
                fact_keys[fact["id"]] = set()
            table_stats["accepted"] += 1
            continue
        if (
            set(row) == {"eventcode", "count"}
            and all(re.fullmatch("[0-9]{1,9}", v) for v in row.values())
            and len(counts) < 10
        ):
            counts.append((row["eventcode"], int(row["count"])))
            table_stats["accepted"] += 1
            if "event_counts" not in caps:
                caps.append("event_counts")
            continue
        typed = table_fact(row)
        if not typed:
            table_stats["skipped"] += 1
            continue
        kind, data = typed
        aliases = []
        row_keys = {}
        host_bound = False
        for field in ("host", "alert_id", "incident"):
            value = row.get(field, "")
            if not re.fullmatch("[a-z0-9][a-z0-9._-]{1,127}", value) or value in {
                "unknown",
                "missing",
                "null",
                "undefined",
                "redacted",
                "none",
                "localhost",
            }:
                continue
            key = sha256((case + "|" + field + "|" + value).encode()).digest()
            row_keys[field] = key
            aliases.append(key)
            host_bound |= field == "host"
        if kind in {"response_check", "recovery", "exposure"} and not host_bound:
            table_stats["skipped"] += 1
            continue
        entity = str(uuid5(UUID(case), aliases[0].hex())) if aliases else None
        if not add(kind, entity, **data):
            table_stats["skipped"] += 1
            continue
        if kind == "alert":
            for key in aliases:
                table_states[key].add(data["state"])
        if kind == "alert" and host_bound and "alert_id" in row_keys:
            alert_rows[(row_keys["host"], row_keys["alert_id"])].add(data["state"])
        claim = browser_comparisons.table_claim(case, kind, data, row, row_keys)
        if claim:
            comparison_claims.append(claim)
        keys.update(aliases)
        fact_keys[facts[-1]["id"]] = set(aliases)
        table_stats["accepted"] += 1
    table_kinds = {fact["type"] for fact in facts[table_start:]}
    provisional = list(browser_table_facts.provisional_tables(case, evidence, content, when))
    anonymous = list(browser_sequences.anonymous_tables(case, evidence, content, when))
    if provisional or anonymous:
        table_stats["provisional"] = len(provisional) + sum(len(options[0]) for options in anonymous)
    if table_stats["accepted"]:
        caps.append("visible_table")
    lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip() and not line.startswith("\t")
    ]
    # Treat aggregate codes as counts only. Without a log provider a code is ambiguous.
    for i, line in enumerate(lines[:1024]):
        if len(line) > 512 or NEGATIVE.search(line):
            continue
        key = KEY.fullmatch(line)
        if key and len(keys) < 16:
            field, value = key.groups()
            field = field.lower()
            if value.lower() in {
                "unknown",
                "null",
                "none",
                "redacted",
                "undefined",
                "localhost",
                "missing",
            }:
                continue
            if field == "sha256" and not re.fullmatch("[a-fA-F0-9]{64}", value):
                continue
            if field in {"host", "device", "asset"}:
                field, value = "host", value.lower()
            if field in {"alert_id", "incident"}:
                value = value.lower()
            keys.add(sha256((case + "|" + field + "|" + value).encode()).digest())
        if line.lower() in ("eventcode", "eventid", "event_id") and lines[
            i + 1 : i + 2
        ] == ["count"]:
            for j in range(i + 2, min(i + 22, len(lines) - 1), 2):
                if not all(re.fullmatch("[0-9]{1,9}", x) for x in lines[j : j + 2]):
                    break
                counts.append((lines[j], int(lines[j + 1])))
            if counts and "event_counts" not in caps:
                caps.append("event_counts")
        alert = re.fullmatch(
            r"(?:alert[: ]+)?(critical|high|medium|low) (?:alert )?(open|resolved)(?: alert)?",
            line,
            re.I,
        )
        if alert and "alert" in line.lower():
            add("alert", severity=alert[1].lower(), state=alert[2].lower())
        auth = re.fullmatch(
            r"(failed|successful) (?:login|sign-in|authentication)(?:[: ]+([1-9][0-9]{0,5}))?",
            line,
            re.I,
        )
        if auth:
            add(
                "activity",
                category="authentication",
                outcome="failure" if auth[1].lower() == "failed" else "success",
                count=int(auth[2] or 1),
            )
        if line.lower() == "mfa disabled":
            add("identity", event="mfa_disabled", authorized="unknown")
        if line.lower() == "policy drift detected":
            add("cloud", finding="policy_drift", state="present", authorized="unknown")
        if line.lower() == "restore check failed":
            add("recovery", check="restore", result="fail", baseline="unknown")
        if line.lower() == "telemetry missing":
            add("coverage", state="missing")
        if line.lower() == "response dependency check failed":
            add("response_check", check="dependencies", passed="no")
        exposure = re.fullmatch(
            r"(critical|high|medium|low) exposure: reachable", line, re.I
        )
        if exposure:
            add(
                "exposure",
                severity=exposure[1].lower(),
                reachable="yes",
                mitigated="unknown",
            )
        trial = re.fullmatch(
            r"(benign|malicious) detection trial: expected (match|miss), observed (match|miss)",
            line,
            re.I,
        )
        if trial:
            add(
                "detection",
                cohort=trial[1].lower(),
                matched=trial[3].lower() == "match",
                expected_match=trial[2].lower() == "match",
            )
        intel = re.fullmatch(r"Indicator match valid until ([0-9T:Z.-]{20,27})", line)
        if intel:
            try:
                rules.at(intel[1])
            except InvalidIdentityInput:
                continue
            add("intelligence", match=True, valid_until=intel[1])
        artifact = re.fullmatch(
            r"(Memory dump|Malware artifact) SHA256: ([a-f0-9]{64})", line, re.I
        )
        if artifact:
            memory = artifact[1].lower() == "memory dump"
            value = artifact[2].lower()
            add(
                "forensic_artifact",
                entity=str(uuid5(UUID(case), value)),
                artifact_digest=value,
                analysis="coordinate_memory_dump_analysis"
                if memory
                else "examine_malware_artifacts",
                artifact_kind="memory_dump" if memory else "malware",
                state="present",
                integrity="unknown",
                custody="unknown",
                record_count=1,
                clock_state="unknown",
                authorized="unknown",
            )
    add("artifact", integrity="match", custody="unknown")
    passages = candidate_passages(content)
    overview = understand(
        survey["title"], survey["headings"], lines, list(allowed_links(orientation))
    )
    return dict(
        overview=overview,
        table_stats=table_stats,
        table_kinds=table_kinds,
        transfers=transfers,
        verifications=verifications,
        verification_gap=verification_gap,
        transfer_gap=transfer_gap,
        incomplete_transfers=sorted(incomplete_transfers),
        reported_events=reported_events,
        peer_gap=peer_gap,
        operation_reviews=operation_reviews,
        operation_gap=operation_gap,
        provisional_events=provisional,
        anonymous_tables=anonymous,
        span_gap=span_gap,
        incomplete_traces=sorted(incomplete_traces),
        has_spans=bool(incomplete_traces)
        or any("span_id" in e["subjects"] for e in reported_events),
        comparison_claims=comparison_claims,
        table_states=table_states,
        alert_rows=alert_rows,
        fact_keys=fact_keys,
        tab=lease,
        evidence=evidence,
        when=when,
        keys=keys,
        facts=facts,
        counts=counts[:10],
        page=sha256(orientation["source_url"].encode()).digest(),
        candidates={
            sha256(url.encode()).digest(): hinted_role(
                url, orientation.get("candidate_roles", {})
            )
            for url in allowed_links(orientation)
            if url != orientation["source_url"]
        },
        host=urlsplit(orientation["source_url"]).netloc,
        platform=labels[0] if len(labels) == 1 else "Unknown console",
        capabilities=caps,
        leads=sorted({x["family"] for x in passages["findings"]}),
        links=orientation["read_only_candidate_count"],
        routing=dict(supervision=orientation["supervision"])
        if "supervision" in orientation
        else None,
    )


# Each invocation runs only on a projection of admissible, typed case facts.
# Do not attach a source-verification claim or pass a synthetic custody chain.
# Local analysis only. A data field never becomes a callable or a command.
# Match a closed catalog discriminator *and* its role and fact type.
def additional_skills(role, doc, *, rank=None):
    from gabriel.identity import (
        catalog_skills as catalog,
        catalog_intel_hunt as intel,
        catalog_response_recovery as response,
        catalog_exposure_cloud_extended as exposure,
        catalog_scope_extended as scope,
        catalog_telemetry_triage as triage,
    )

    direct = {
        "response_milestone": "review_response_sla",
        "remediation_validation": "review_remediation_validation",
        "response_rollback": "review_response_rollback",
        "vulnerability_exception": "review_vulnerability_exceptions",
        "control_trial": "review_compensating_controls",
        "software_lifecycle": "review_end_of_support",
        "cloud_rbac_grant": "review_cloud_rbac_grants",
        "cloud_network_rule": "review_cloud_network_rules",
        "containment_effectiveness": "review_containment_effectiveness",
        "post_remediation": "review_post_remediation_evidence",
        "patch_state": "review_patch_compliance",
        "response_scenario": "select_response_playbook",
        "response_check": "analyze_response_dependencies",
        "recovery": "review_incident_closure_evidence",
        "source_coverage": "map_source_coverage",
        "timeline_event": "normalize_incident_timeline",
        "powershell_execution": "review_powershell_activity",
        "intel_lifecycle": "review_intelligence_lifecycle",
        "vulnerability_sla": "review_vulnerability_sla",
        "identity_location": "review_impossible_travel_candidates",
        "identity_account": "identify_orphaned_accounts",
        "identity_group_change": "monitor_privileged_group_membership",
        "identity_workload": "review_non_human_identity_governance",
        "identity_edge": "analyze_privilege_escalation_paths",
        "identity_permission": "identify_excessive_permissions",
        "identity_session": "investigate_session_hijacking_indicators",
        "identity_token": "detect_suspicious_token_usage",
        "identity_oauth": "analyze_oauth_application_permissions",
        "identity_policy": "assess_conditional_access_policy",
        "identity_lifecycle": "verify_identity_lifecycle_controls",
        "identity_federation": "assess_federation_sso_configuration",
        "cloud_storage_access": "assess_cloud_storage_exposure",
        "cloud_audit_window": "review_cloud_audit_coverage",
        "response_plan": "plan_incident_response",
        "response_authorization": "validate_response_authorization",
        "response_escalation": "coordinate_incident_escalation",
        "change_impact": "assess_emergency_change_impact",
        "service_continuity": "assess_business_continuity_impact",
        "recovery_point": "review_recovery_point",
        "recovery_time": "review_recovery_time",
        "recovery_readiness": "assess_disaster_recovery_readiness",
        "recovery_dependency": "map_recovery_dependencies",
        "residual_risk": "track_residual_risk_acceptance",
        "malware_indicator_assertion": "review_reported_malware_indicators",
        "binary_analysis_coverage": "review_binary_analysis_coverage",
    }
    keyed = {
        "telemetry_metric": triage.TELEMETRY_SKILLS,
        "triage_signal": triage.ALERT_SKILLS,
        "scope_relation_v2": scope.SKILL_RELATIONS,
    }
    mapped = {
        "directory_control": (
            "platform",
            {
                "review_active_directory_posture": "active_directory",
                "review_entra_id_posture": "entra_id",
            },
        ),
        "backup_assurance": (
            "check",
            {
                "verify_backup_integrity": "integrity",
                "assess_backup_immutability": "immutability",
            },
        ),
        "intelligence_assertion": ("topic", intel.INTELLIGENCE_SKILLS),
        "hunt_observation": ("behavior", intel.HUNT_SKILLS),
        "response_target": ("action", response.RESPONSE_TARGET_SKILLS),
        "recovery_validation": ("check", response.RECOVERY_VALIDATION_SKILLS),
        "learning_finding": ("category", response.LEARNING_SKILLS),
    }
    selected = defaultdict(list)
    for fact in doc["facts"]:
        kind, data = fact["type"], fact["data"]
        if kind not in rules.ROLE_TYPES[role]:
            continue
        names = []
        if kind in direct:
            names.append(direct[kind])
        if role == "malware_memory_exploit":
            from gabriel.identity.catalog_dfir_artifacts import CANDIDATE_FACT_TYPES

            for candidate, schema in CANDIDATE_FACT_TYPES.items():
                if schema != kind:
                    continue
                if schema in {
                    "forensic_timeline_assertion",
                    "forensic_tool_provenance",
                    "artifact_lookalike_assertion",
                }:
                    expected = (
                        "memory_dump"
                        if candidate.startswith("review_memory_")
                        else "malware"
                    )
                    if data["artifact_kind"] != expected:
                        continue
                names.append(candidate)
        if kind == "scope_link":
            names.append("map_asset_relationships")
            if data["relation"] == "process_parent":
                names.append("review_process_parentage")
            elif data["relation"] == "remote_session":
                names.append("reconstruct_reported_remote_paths")
        if kind == "forensic_artifact":
            from gabriel.identity.catalog_dfir_artifacts import SKILL_KINDS

            if data["artifact_kind"] in {"memory_dump", "malware"}:
                names.append("review_exploit_authorization_context")
            if SKILL_KINDS.get(data["analysis"]) == data["artifact_kind"]:
                names.append(data["analysis"])
                if data["artifact_kind"] == "memory_dump":
                    names.extend(
                        (
                            "review_memory_dump_integrity",
                            "review_memory_artifact_custody",
                            "review_memory_artifact_scope",
                        )
                    )
                elif data["artifact_kind"] == "malware":
                    names.append("review_malware_artifact_custody")
        if kind == "identity_account" and data["kind"] == "human":
            names.append("identify_dormant_accounts")
            if data["enabled"]:
                names.append("review_mfa_coverage_bypass")
        if kind == "identity_workload" and data["kind"] == "service":
            names.append("analyze_service_account_security")
        if kind == "identity_policy":
            names.append("evaluate_zero_trust_access_policy")
        if kind == "identity_lifecycle":
            names.append("review_joiner_mover_leaver_access")
        if kind in keyed and data["check"] in keyed[kind]:
            names.append(data["check"])
        if kind in mapped:
            field, values = mapped[kind]
            names.extend(n for n, v in values.items() if v == data[field])
        if kind == "detection_trial" and data["cohort"] in {"malicious", "adversarial"}:
            names.append("analyze_false_negatives")
        if kind == "detection_trial" and data["cohort"] == "benign":
            names.append("review_false_positive_fixtures")
        if kind == "artifact":
            names.append("audit_provenance")
        for name, (owner, expected, field, conditions) in exposure.SKILL_SPECS.items():
            if owner == role and kind == expected and data[field] in conditions:
                names.append(name)
        for name in names:
            if catalog.SKILLS.get(name) == role or (
                name == "audit_provenance" and role == "dfir_evidence"
            ):
                selected[name].append(fact)
    if role == "exposure_vulnerability":
        items = selected.get("review_vulnerability_sla", [])
        if len(items) > 1:
            selected["review_vulnerability_recurrence"] = items
    if role == "incident_scoping":
        events = [
            f
            for f in doc["facts"]
            if f["entity_id"]
            and f["type"] in {"activity", "identity", "alert", "cloud"}
        ]
        if len({f["evidence_id"] for f in events}) > 1:
            selected["correlate_system_events"] = events
    if role == "detection_engineering":
        from gabriel.identity.catalog_detection import METADATA_SKILLS
        from gabriel.identity.catalog_detection_sources import FORMAT_NAMES

        grouped = defaultdict(list)
        for fact in doc["facts"]:
            if fact["type"] in rules.ROLE_TYPES[role]:
                grouped[fact["type"]].append(fact)
        trials = grouped["detection_trial"]
        outcomes = defaultdict(set)
        for f in trials:
            data = f["data"]
            key = (data["rule_digest"], data["engine_digest"], data["fixture_digest"])
            outcomes[key].add((data["cohort"], data["expected_match"], data["matched"]))
        if any(len(values) > 1 for values in outcomes.values()):
            # Conflicting controls prevent counting either kind of error reliably.
            selected["review_false_positive_fixtures"] = trials
            selected["analyze_false_negatives"] = trials
        for axis, name in (
            ("rule_digest", "review_detection_fixture_divergence"),
            ("engine_digest", "review_detection_engine_drift"),
        ):
            if len({f["data"][axis] for f in trials}) > 1:
                selected[name] = trials
        specs, benches = grouped["detection_spec"], grouped["detection_benchmark"]
        if specs:
            for name in METADATA_SKILLS:
                if not benches and name in {
                    "review_detection_optimization",
                    "benchmark_detection_performance",
                }:
                    continue
                selected[name] = specs + trials + benches
        for name, fmt in FORMAT_NAMES.items():
            sources = [
                f for f in grouped["detection_source"] if f["data"]["format"] == fmt
            ]
            if sources:
                selected[name] = sources + grouped["detection_event"]
    # Once triggered, preserve contrary observations for the same schema.
    for name in selected:
        if name in exposure.SKILL_SPECS or name in {
            "analyze_false_negatives",
            "review_false_positive_fixtures",
        }:
            kind = selected[name][0]["type"]
            selected[name] = [f for f in doc["facts"] if f["type"] == kind]
    names = sorted(selected)
    ordered = rank(names) if rank else names
    if sorted(ordered) != names:
        raise ValueError("Skill ranking changed eligibility")
    return [run_skill(name, doc, selected[name]) for name in ordered]


def local_skill(role, doc):
    name, required = SKILL_INPUTS[role]
    inputs = [
        f
        for f in doc["facts"]
        if f["type"] in required.split() and f["type"] in rules.ROLE_TYPES[role]
    ]
    if not inputs:
        return dict(
            name=name,
            executed=False,
            status="needs " + required.replace(" ", " or "),
            metrics={},
            evidence=[],
        )
    return run_skill(name, doc, inputs)


def run_skill(name, doc, inputs):
    from gabriel.identity import grounded_skills

    result = grounded_skills.evaluate(name, dict(doc, facts=inputs))
    metrics = hermes_dispatch.routing_metrics(result)
    return dict(
        name=name,
        executed=True,
        status=result["status"],
        metrics=metrics,
        evidence=list(dict.fromkeys(f["evidence_id"] for f in inputs)),
    )


def conflicting_alerts(samples):
    """Compare only host and alert IDs present together on the same typed row."""
    seen = defaultdict(list)
    for sample in samples:
        for pair, states in sample.get("alert_rows", {}).items():
            seen[pair].append((sample["tab"], sample["evidence"], states))
    for entries in seen.values():
        refs = list(
            dict.fromkeys(
                ref
                for tab, ref, states in entries
                if any(
                    tab != other
                    and any(left != right for left in states for right in statuses)
                    for other, _, statuses in entries
                )
            )
        )
        if len(refs) >= 2:
            yield dict(
                evidence=refs,
                challenge="The same device and alert ID appear open and resolved across tabs. Check the timeline and audit history for state changes, stale views or reused identifiers. Current status is unknown.",
            )


def review_priorities(samples, *, event_questions=None):
    """Separate missing authorization, reported denial and visibility loss."""
    groups = defaultdict(list)
    for sample in samples:
        for fact in sample["facts"]:
            kind, data = fact["type"], fact["data"]
            if kind == "identity" and data["event"] in {"privilege_grant", "mfa_disabled"}:
                owner = "identity_access"
                activity = data["event"].replace("_", " ")
            elif kind == "cloud" and data["state"] == "present":
                owner = "cloud_supply_chain"
                activity = data["finding"].replace("_", " ")
            elif kind == "coverage" and data["state"] != "available":
                groups["telemetry_health", "gap", "Collection is incomplete. Confirm the missing interval before inferring inactivity."].append(fact["evidence_id"])
                continue
            else:
                continue
            state, message = {
                "yes": ("reported_approved", "Reported as approved. Verify the actor, time and scope before clearing."),
                "unknown": ("check_scope", "Approval is unknown. Check the change record before assigning intent."),
                "no": ("prompt_review", "Reported as unauthorized. Preserve the record and verify impact promptly."),
            }[data["authorized"]]
            groups[owner, state, activity.capitalize() + " · " + message].append(fact["evidence_id"])
    if event_questions is None:
        event_questions = browser_table_facts.event_questions(samples)[:16]
    order = ["prompt_review", "check_scope", "gap", "reported_approved"]
    priorities = [
        dict(
            owner=role, state=state, summary=message, evidence=list(dict.fromkeys(refs))
        )
        for (role, state, message), refs in groups.items()
    ]
    # Equal wording and timestamps do not imply the same subject.
    return sorted(
        priorities + event_questions, key=lambda item: order.index(item["state"])
    )


def review_packets(sequence, document, samples):
    """Keep each approved view intact and preserve citations across packets."""
    from gabriel.identity.specialist_team import coordinate_team

    packets = []
    facts = []
    size = 0
    for sample in samples:
        group = sample["facts"]
        weight = len(rules.canonical(group))
        if facts and (len(facts) + len(group) > 128 or size + weight > 65000):
            packets.append(facts)
            facts, size = [], 0
        facts.extend(group)
        size += weight
    packets.append(facts)
    merged = {}
    failures = defaultdict(int)
    for batch in packets:
        results = coordinate_team(
            sequence,
            dict(document, facts=batch),
            "evidence/"
            + (batch[-1]["evidence_id"] if batch else samples[-1]["evidence"]),
        )
        for role, current in results.items():
            if current["skill"]["status"] == "worker_unavailable":
                failures[role] += 1
            earlier = merged.get(role)
            if not earlier:
                merged[role] = current
                continue
            if earlier["state"] == "abstained" and current["state"] != "abstained":
                earlier, current = current, earlier
                merged[role] = earlier
            # Preserve each execution separately. Summing overlapping views
            # could count the same incident twice.
            if current["skill"]["executed"] and not earlier["skill"]["executed"]:
                earlier["skill"] = current["skill"]
            elif current["skill"]["executed"]:
                earlier["additional_skills"].append(current["skill"])
            earlier["additional_skills"].extend(current["additional_skills"])
            earlier.setdefault("concerns", []).extend(current.get("concerns", []))
            earlier["evidence"] = list(
                dict.fromkeys(earlier["evidence"] + current["evidence"])
            )
            if current["priority"] == "urgent_review":
                earlier["priority"] = current["priority"]
                earlier["finding"] = current["finding"]
                earlier["challenge"] = current["challenge"]
            if current.get("peer_review") and "peer_review" not in earlier:
                earlier["peer_review"] = current["peer_review"]
    for role, count in failures.items():
        merged[role]["unavailable_batches"] = count
    return merged, len(packets)


def referral_subjects(case, sample, role):
    """Use the primary subject of each relevant row, never all keys on a page."""
    subjects = set()
    for fact in sample["facts"]:
        if fact["type"] not in rules.ROLE_TYPES[role] or fact["type"] == "artifact":
            # Every capture has an integrity receipt, including blank views.
            continue
        subject = fact["entity_id"]
        if not subject and not sample["table_stats"]["accepted"] and len(sample["keys"]) == 1:
            subject = str(uuid5(UUID(case), next(iter(sample["keys"])).hex()))
        subjects.add(subject)
    return subjects


def referral_return(case, question, views, anchor):
    """A check on a different target cannot satisfy a subject-specific request."""
    if not anchor - {None}:
        # General questions such as sensor availability can be unscoped.
        return None
    ref = question["returned"]
    observed = referral_subjects(case, views[ref], question["recipient"])
    alert_pairs = set()
    if question["sender"] == question["recipient"] == "alert_triage":
        for source in question["evidence"]:
            alert_pairs.update(views[source]["alert_rows"])
    returned_pairs = set(views[ref]["alert_rows"])
    if ref in question["evidence"]:
        state = "repeated"
    elif len(anchor) != 1 or len(observed) > 1:
        state = "ambiguous"
    elif alert_pairs and (len(alert_pairs) > 1 or len(returned_pairs) > 1):
        state = "ambiguous"
    elif observed != anchor or (alert_pairs and alert_pairs != returned_pairs):
        state = "unlinked"
    elif not question["checks"]:
        state = "uncited"
    else:
        state = "additional"
    return dict(state=state, evidence=list(dict.fromkeys([*question["evidence"], ref])))


def retained_returns(case, samples, report, referrals):
    """Offer already checked evidence for challenge, without claiming a new visit."""
    from gabriel.identity.referral_memory import basis

    views = {s["evidence"]: s for s in samples}
    for question in referrals:
        refs = question["evidence"]
        scope = basis(case, samples, report, question["sender"], refs)
        if not scope or not scope[1] or any(views[r]["table_stats"]["skipped"] for r in refs):
            continue
        pairs = {pair for source in refs for pair in views[source]["alert_rows"]}
        role = question["recipient"]
        result = report["roles"][role]
        checks = defaultdict(list)
        for run in (result["skill"], *result["additional_skills"]):
            if run["executed"]:
                for ref in run["evidence"]:
                    checks[ref].append(run["name"])
        for sample in reversed(samples):
            ref = sample["evidence"]
            if ref in refs or not checks.get(ref) or sample["table_stats"]["skipped"]:
                continue
            candidate = basis(case, samples, report, role, [ref])
            if not candidate or candidate[0] != scope[0] or not candidate[1] - scope[1]:
                continue
            # A matching host alone cannot connect distinct alerts. Require the
            # full alert pair when both sides contain alerts, even across roles.
            if pairs and any(f["type"] == "alert" for f in sample["facts"]):
                if len(pairs) != 1 or pairs != set(sample["alert_rows"]):
                    continue
            row = dict(question, returned=ref, checks=checks[ref], retained=True)
            review = referral_return(case, row, views, {scope[0]})
            if review and review["state"] == "additional":
                row["return_review"] = review
                yield row, scope[0]
                break


def public_routing(routing):
    if not routing or not {
        "timing_test",
        "identity_assessments",
        "operation_assessments",
        "peer_comparison",
        "peer_timing",
        "operation_positions",
        "transfer_review",
        "transfer_inquiry",
        "path_choices",
        "referral_basis",
    }.intersection(routing.get("supervision", {})):
        return routing
    return dict(
        routing,
        supervision={
            k: v
            for k, v in routing["supervision"].items()
            if k not in {"peer_timing", "peer_comparison", "timing_test", "operation_positions", "operation_assessments", "identity_assessments", "transfer_review", "transfer_inquiry", "path_choices", "referral_basis"}
        },
    )


def coordinate(case, samples, *, operation_states=None, peer_menu=None, peer_anchors=None):
    from gabriel.identity import adaptive_skills

    routing = samples[-1].get("routing") or {}
    lead = (routing.get("supervision") or {}).get("lead")
    priority = [lead, TRANSFER[lead]] if lead in ROLES else []
    sequence = list(dict.fromkeys([*priority, *ROLES]))
    sources = defaultdict(list)
    for row in samples:
        for key in sorted(row["keys"]):
            sources[key].append(row)
    links = []
    for key, rows in sources.items():
        if len({r["tab"] for r in rows}) < 2:
            continue
        refs = list(dict.fromkeys(r["evidence"] for r in rows))
        previous = next((link for link in links if link["evidence"] == refs), None)
        states = {
            state
            for r in rows
            for state in (
                r["table_states"].get(key, set())
                | {
                    f["data"]["state"]
                    for f in r["facts"]
                    if f["type"] == "alert"
                    and not f["entity_id"]
                    and not r["table_stats"]["accepted"]
                }
            )
        }
        if previous:
            if states == {"open", "resolved"}:
                previous[
                    "challenge"
                ] = "Open and resolved alerts appear near the same key. Verify alert IDs and time order."
            continue
        links.append(
            dict(
                evidence=refs,
                distinct_sites=len({r["host"] for r in rows}),
                challenge="Open and resolved alerts appear near the same key. Verify alert IDs and time order."
                if states == {"open", "resolved"}
                else "Shared key across tabs. Check for mirrored data or reused identifiers.",
            )
        )
    doc = dict(
        version="specialist-facts-v1",
        case_id=case,
        as_of=max((s["when"] for s in samples), key=rules.at),
        facts=[f for s in samples for f in s["facts"]],
    )
    from gabriel.identity import evidence_ranking
    from gabriel.identity.routing_model import route_roles
    ranked = evidence_ranking.rank("roles", doc["facts"], sequence)
    ranked, production_routing = route_roles(ranked, doc["facts"])
    sequence = list(dict.fromkeys([*priority, *ranked]))
    roles, packet_count = review_packets(sequence, doc, samples)

    response = [f for f in doc["facts"] if f["type"] == "response_check"]
    if response and (
        any(f["entity_id"] is None for f in response)
        or len({f["entity_id"] for f in response}) != 1
    ):
        # Independent browser rows may refer to unrelated devices. A union of
        # successful checks must never read as one complete response plan.
        roles["response_remediation"].update(
            finding="Checks span different or unverified targets. Response readiness is unestablished.",
            evidence=list(dict.fromkeys(f["evidence_id"] for f in response)),
        )

    def role_bindings(role):
        bindings = defaultdict(list)
        for sample in samples:
            if sample["evidence"] not in roles[role]["evidence"]:
                continue
            for fact in sample["facts"]:
                if fact["type"] not in rules.ROLE_TYPES[role]:
                    continue
                # A shared identifier elsewhere on a multi-row page cannot
                # bind an unrelated row to the recipient's finding.
                aliases = sample["fact_keys"].get(fact["id"])
                if aliases is None:
                    aliases = (
                        sample["keys"]
                        if not sample["table_stats"]["accepted"]
                        and len(sample["keys"]) == 1
                        else ()
                    )
                for key in aliases:
                    bindings[key].append(sample)
        return bindings

    bindings = {role: role_bindings(role) for role in roles}
    exchanges = []
    for sender in sequence:
        recipient = TRANSFER[sender]
        a, b = roles[sender], roles[recipient]
        if not a["evidence"]:
            continue
        shared = [ref for ref in a["evidence"] if ref in b["evidence"]]
        linked = next(
            (
                (key, left, right)
                for key in sorted(bindings[sender].keys() & bindings[recipient].keys())
                for left in bindings[sender][key]
                for right in bindings[recipient][key]
                if left["tab"] != right["tab"]
            ),
            None,
        )
        if linked:
            key, left, right = linked
            refs = [left["evidence"], right["evidence"]]
            issue = (
                "Shared key across tabs. Check for mirrored data or reused identifiers."
            )
            if sender == "alert_triage":
                states = defaultdict(list)
                for sample in sources[key]:
                    for fact in sample["facts"]:
                        if fact["type"] != "alert":
                            continue
                        aliases = sample["fact_keys"].get(fact["id"])
                        if (
                            aliases is None
                            and len(sample["keys"]) == 1
                            and not sample["table_stats"]["accepted"]
                        ):
                            aliases = sample["keys"]
                        if aliases and key in aliases:
                            states[fact["data"]["state"]].append(sample["evidence"])
                if "open" in states and "resolved" in states:
                    refs.extend([states["open"][0], states["resolved"][0]])
                    issue = "Open and resolved alerts appear near the same key. Verify alert IDs and time order."
            reply = issue + " " + b["challenge"]
        elif shared:
            reply = "Same capture, no independent confirmation. " + b["challenge"]
            refs = shared
        else:
            reply = "No linked supporting evidence. " + b["challenge"]
            refs = a["evidence"]
        exchanges.append(
            dict(
                sender=sender,
                recipient=recipient,
                finding=a["finding"],
                reply=reply,
                evidence=list(dict.fromkeys(a["evidence"] + refs)),
            )
        )
    operation_paths = {}
    findings = browser_sequences.reconstruct(
        samples, include_witnesses=True, operation_states=operation_states, operation_paths=operation_paths
    )
    comparisons = browser_comparisons.compare(samples, findings)
    conflicts = list(conflicting_alerts(samples))
    deliveries = browser_delivery.assess(samples)
    browser_delivery.link_operations(deliveries, samples, operation_paths)
    traces = browser_traces.assess(samples, deliveries=deliveries)
    browser_delivery.verify_paths(deliveries[:32], samples)
    browser_delivery.replay(deliveries, samples)
    browser_comparisons.replay_choices(deliveries, samples)
    tokens = token_review.replay(samples, deliveries, traces)
    # Bring urgent links into the visible report even behind routine approvals.
    # Keep transfer authorization separate from token enforcement.
    deliveries.sort(key=lambda d: not (
        d.get("identity_link", {}).get("state") == "urgent"
        or d.get("operation_link", {}).get("authorization") == "denial_record"
    ))
    covered = set()
    # Keep ordinary scheduling limits separate from escalation coverage.
    peers = sorted(browser_peers.compare(samples, peer_menu, covered=covered, anchors=peer_anchors), key=lambda g: ("disputed", "candidate", "open").index(g["state"]))
    # A comparison omitted from the visible peer section must not hide its source.
    timing_checks = list(browser_timing.replay(samples, covered=covered if len(peers) <= 16 else ()))
    event_questions = browser_sequences.with_urgent(
        list(browser_delivery.questions(deliveries[:8]))
        + [q for q in browser_delivery.questions(deliveries[8:]) if q["state"] == "prompt_review"]
        + list(browser_traces.questions(traces[:4]))
        # Preserve both measurements for replay while delegating the current question.
        + browser_timing.open_questions(timing_checks)[:4]
        + [
            dict(
                owner=c["owner"],
                state="check_scope",
                summary=c["summary"],
                evidence=c["evidence"],
            )
            for c in comparisons
            if c["owner"] != "incident_scoping"
        ]
        + list(browser_peers.questions(peers[:8]))
        + list(browser_sequences.questions(findings))
        + list(browser_sequences.unresolved_columns(samples))
        + browser_table_facts.event_questions(samples),
        16,
    )
    token_questions = browser_sequences.with_urgent(token_review.questions(tokens), 16)
    linked_questions = list(browser_delivery.linked_questions(deliveries[:32]))
    linked_questions.extend(q for q in browser_delivery.linked_questions(deliveries[32:])
                            if q["state"] == "prompt_review")
    changes = [q for f in findings for q in f.get("outcome_checks", ())]
    changes.sort(key=lambda q: (q["state"] != "prompt_review",
                                 q["outcome_change"] != "conflicting_records",
                                 q["state"] == "reported_approved"))
    event_questions = token_questions + linked_questions + browser_sequences.with_urgent(changes, 8) + event_questions
    followups = specialist_followups.open_checks(samples, roles)
    priorities = review_priorities(
        samples, event_questions=event_questions + list(browser_sequences.specialist_priorities(followups))
    )
    return dict(
        peer_activity=peers[:16],
        peer_omitted=max(0, len(peers)-16),
        token_reviews=tokens[:16],
        token_reviews_omitted=max(0,len(tokens)-16),
        traces=traces[:16],
        traces_omitted=max(0, len(traces) - 16),
        timing_checks=timing_checks,
        authorization_checks=list(browser_delivery.audit_returns(deliveries, samples)),
        deliveries=deliveries[:32],
        deliveries_omitted=max(0, len(deliveries) - 32),
        comparisons=comparisons[:32],
        comparisons_omitted=max(0, len(comparisons) - 32),
        incident_brief=browser_sequences.brief(
            findings,
            priorities,
            conflicts
            + [d["identity_link"] for d in deliveries if d.get("identity_link",{}).get("state")=="conflict"]
            + [d for d in deliveries if d["state"] == "disputed"]
            + [
                c
                for d in deliveries
                for c in d.get("field_checks", ())
                if c["state"] == "conflict"
            ]
            + [t for t in traces if t["state"] == "disputed"]
            + [
                c
                for c in comparisons
                if c["state"] == "disputed" and c["owner"] != "incident_scoping"
            ],
            traces=traces,
            deliveries=deliveries,
            tokens=tokens,
            peers=peers,
        ),
        priorities=priorities,
        specialist_followups=followups,
        production_routing=production_routing,
        roles=roles,
        catalog=adaptive_skills.coverage(roles),
        packet_count=packet_count,
        adaptive_skills=adaptive_skills.browser_rules(samples),
        correlations=links[:16],
        alert_conflicts=conflicts,
        event_questions=event_questions,
        exchanges=exchanges,
        attack_status="unknown",
        model_used=any("model_action" in q for q in changes) or bool(timing_checks) or any(t.get("recommendation") for t in tokens)
        or any("comparison" in g and (not g["comparison"].get("resumed") or bool(g["comparison"].get("timing"))) for g in peers)
        or any("recommendation" in d for d in deliveries)
        or any(specialist_followups.used_model(s) for s in samples),
        confidence="unqualified",
        coverage="partial",
        sources=[
            {
                k: public_routing(r[k]) if k == "routing" else r[k]
                for k in (
                    "tab",
                    "evidence",
                    "when",
                    "platform",
                    "overview",
                    "table_stats",
                    "capabilities",
                    "leads",
                    "counts",
                    "links",
                    "routing",
                )
            }
            for r in samples
        ],
    )


def retain_views(samples, *, supporting=()):
    # Preserve the latest page of every approved
    # tab, then evict the oldest redundant view from a well-represented tab.
    if len(samples) <= 24:
        return samples
    # Keep the discovery view and its return together in live and saved reviews.
    audit_pages = {
        (s["tab"], s["page"])
        for s in samples
        if (s.get("routing") or {}).get("supervision", {}).get("transfer_inquiry")
    }
    latest = {s["tab"]: i for i, s in enumerate(samples)}
    tabs = Counter(s["tab"] for s in samples)
    features = []
    sites = defaultdict(set)
    for s in samples:
        for key in s["keys"]:
            sites[key].add(s["tab"])
        features.append(
            {
                (
                    f["type"],
                    f["data"].get("check"),
                    f["data"].get("state"),
                    f["data"].get("result"),
                    f["data"].get("passed"),
                    f["data"].get("authorized"),
                    f["data"].get("category"),
                    f["data"].get("outcome"),
                )
                for f in s["facts"]
                if f["type"] != "artifact"
            }
        )
    occurrences = Counter(item for group in features for item in group)

    def loss(i):
        sample = samples[i]
        unique = sum(occurrences[x] == 1 for x in features[i])
        linked = any(len(sites[k]) > 1 for k in sample["keys"])
        return (
            bool(
                sample.get("transfers")
                or sample.get("verifications")
                or sample.get("verification_gap")
                or sample.get("incomplete_transfers")
                or sample.get("transfer_gap")
                or sample.get("has_spans")
                or sample.get("span_gap")
                or (sample["tab"], sample["page"]) in audit_pages
                or any(
                    tab == sample["tab"]
                    and sample.get("candidates", {}).get(page) == "identity_access"
                    for tab, page in audit_pages
                )
            ),
            unique,
            sample["evidence"] in supporting,
            linked,
            bool(features[i] or sample["counts"]),
            -tabs[sample["tab"]],
            i,
        )

    victim = min((i for i, s in enumerate(samples) if i != latest[s["tab"]]), key=loss)
    retained = samples[:victim] + samples[victim + 1 :]
    # A lost contradiction must never upgrade a delivery into a match.
    lost = samples[victim]
    if (
        lost.get("verifications")
        or lost.get("verification_gap")
        or lost.get("verification_evicted")
    ):
        retained[-1] = dict(retained[-1], verification_evicted=True)
    if lost.get("has_spans") or lost.get("span_gap") or lost.get("span_evicted"):
        retained[-1] = dict(retained[-1], span_evicted=True)
    if (
        lost.get("transfers")
        or lost.get("incomplete_transfers")
        or lost.get("transfer_gap")
        or lost.get("transfer_evicted")
    ):
        retained[-1] = dict(retained[-1], transfer_evicted=True)
    return retained


def update_views(samples, item, *, supporting=()):
    key = item["tab"], item["page"]
    prior = [s for s in samples if (s["tab"], s["page"]) != key]
    if any(s.get("verification_evicted") for s in samples):
        item = dict(item, verification_evicted=True)
    if any(s.get("span_evicted") for s in samples):
        item = dict(item, span_evicted=True)
    if any(s.get("transfer_evicted") for s in samples):
        item = dict(item, transfer_evicted=True)
    return retain_views(prior + [item], supporting=supporting)


class ViewCoverage:
    """Per-lease coverage survives working-set eviction. No link grants or raw URLs."""

    def __init__(self):
        self.discovered = {}
        self.visited = defaultdict(set)

    def add(self, item):
        tab = item["tab"]
        self.visited[tab].add(item["page"])
        for digest, role in item.get("candidates", {}).items():
            self.discovered[tab, digest] = role

    def summary(self):
        remaining = Counter(
            role
            for (tab, digest), role in self.discovered.items()
            if digest not in self.visited[tab]
        )
        return dict(
            candidates=len(self.discovered),
            uncaptured=sum(remaining.values()),
            unassigned=remaining.pop(None, 0),
            roles=dict(sorted(remaining.items())),
        )


class LocalRoom:
    """Session-only evidence selection. Raw text stays in evidence storage."""

    def __init__(self, case):
        self.case = str(case)
        self.run_id = str(uuid4())
        self.reviews = None
        if root := os.getenv("GABRIEL_DEVICE_QUEUE"):
            from gabriel.identity.device_review import Reviews, Challenges

            from gabriel.identity.device_handoffs import Handoffs
            from gabriel.identity.device_inquiries import Inquiries

            self.inquiries = Inquiries(root)
            self.reviews = Reviews(root)
            self.challenges = Challenges(root)
            self.handoffs = Handoffs(root)
        self.lock = Lock()
        # Order planning through publication within one case. Stop, reads and
        # independent navigation never wait on the model's publication lock.
        self.publication = Lock()
        self.samples = []
        self.report = None
        self.revision = 0
        self.closed = False
        self.coverage = ViewCoverage()
        self.routes = defaultdict(set)
        self.extended_leases = set()
        self.queue = os.getenv("GABRIEL_HERMES_QUEUE")
        self.decisions = {}
        self.check_bindings = {}
        self.peer_bindings = {}
        self.mapping_bindings = {}
        self.token_bindings = {}
        self.link_bindings = {}
        self.referral_bindings = {}
        self.tab_versions = defaultdict(int)
        self.followups = {}
        self.planned_questions = {}
        self.tick_questions = {}
        self.audit_hints = {}
        self.audit_visits = {}

    def approve_extended_lease(self, lease):
        # Scope is fixed at pairing. A later view cannot expand an existing grant.
        with self.lock:
            key = str(lease)
            if self.closed or key in self.routes or key in self.extended_leases:
                raise AccessDenied("investigation_scope_changed")
            self.extended_leases.add(key)

    def _resume_questions(self, ready, samples, report):
        # Revalidate when another tab contributes evidence or a live worker
        # supplies a newer question while the supervisor is deciding.
        views = {s["evidence"]: s for s in samples}
        for sample in samples:
            ref = sample["evidence"]
            plan = (sample.get("routing") or {}).get("supervision", {})
            q = self.referral_bindings.get(ref)
            if not q or not plan.get("resumed_referral") or self.decisions.get(ref) != plan:
                continue
            if any(other["sender"] == q["sender"] for other in ready):
                continue
            from gabriel.identity.referral_memory import basis, has_answer
            scope = basis(self.case, samples, report, q["sender"], q["evidence"])
            if scope and not has_answer(self.case, views, report, q, q["evidence"], scope):
                ready.append(q)

    def _questions(self, report, samples, *, arrival=True):
        # Project the return before ranking the next page. Planning may be
        # cancelled, so commit the projection only in record().
        if not self.reviews:
            return [], {}
        from gabriel.identity.device_review import referrals

        current = list(referrals(self.reviews.matching(report)))
        ready = list(current)
        ready.extend(self.inquiries.snapshot(report))
        self._resume_questions(ready, samples, report)
        views = {s["evidence"]: s for s in samples}
        active = views.keys()
        item = samples[-1]
        followups = {}
        # A challenge inherits the subject of its particular evidence chain.
        # Keep these identifiers in memory only, outside the returned report.
        scopes = defaultdict(set)
        retained = list(retained_returns(self.case, samples, report, current))
        for row, anchor in retained:
            scopes[tuple(row["evidence"]) + (row["returned"],)].add(anchor)
        for key, old in sorted(self.followups.items(), key=lambda item: len(item[1]["evidence"])):
            # Rebuild retained matches against the current skill citations.
            if old.get("retained") or not set(old["evidence"]) <= active:
                continue
            if (
                old.get("inquiry")
                and {
                    k: v
                    for k, v in old.items()
                    if k not in ("returned", "checks", "return_review")
                }
                not in ready
            ):
                continue
            question = dict(old)
            if "returned" not in question:
                if arrival and key[:2] == (item["tab"], item["page"]):
                    question["returned"] = item["evidence"]
                elif not question.get("challenge") and question not in ready:
                    continue
            if "returned" in question:
                if question["returned"] not in active:
                    continue
                role = report["roles"][question["recipient"]]
                question["checks"] = [
                    run["name"]
                    for run in [role["skill"], *role["additional_skills"]]
                    if run["executed"] and question["returned"] in run["evidence"]
                ]
                if question.get("inquiry"):
                    question["return_review"] = browser_comparisons.review_return(
                        question, report, samples
                    )
                else:
                    chain = tuple(question["evidence"])
                    if question.get("challenge") or question.get("handoff"):
                        anchor = scopes.get(chain, set())
                    else:
                        anchor = set()
                        for ref in chain:
                            anchor.update(referral_subjects(self.case, views[ref], question["sender"]))
                    review = referral_return(self.case, question, views, anchor)
                    if review:
                        question["return_review"] = review
                        if review["state"] == "additional":
                            scopes[chain + (question["returned"],)].update(anchor)
                        else:
                            # Keep the page's checks in its own role report. Do not
                            # forward them as answers or commission a false challenge.
                            question["checks"] = []
            followups[key] = question
        for row, _ in retained:
            if any(existing.get("checks") and all(existing.get(k) == row[k] for k in
                   ("sender", "recipient", "step", "evidence")) for existing in followups.values()):
                continue
            chain = tuple(row["evidence"])
            followups[("retained", None, row["sender"], row["step"], chain)] = row
        # Rebuild from current joined evidence, including on late conflicts.
        from gabriel.identity.device_review import transfer_returns
        for review in transfer_returns(report, samples):
            followups[("transfer", None, review["sender"], review["step"],
                       tuple(review["evidence"]), review["returned"])] = review
        challenges = self.challenges.snapshot(followups.values())
        assessments = browser_comparisons.assess(
            challenges, report["comparisons"], samples, report["comparisons_omitted"]
        )
        unresolved = [
            q
            for q, result in zip(challenges, assessments)
            if result["state"] in {"unresolved", "disputed"}
        ]
        challenges.extend(self.handoffs.snapshot(followups.values(), challenges))
        ready.extend(challenges)
        for key, record in list(followups.items()):
            if record.get("challenge") and not any(
                all(record.get(k) == v for k, v in q.items()) for q in challenges
            ):
                del followups[key]
        # A cited page may still lack a comparable record. Let another
        # eligible destination compete without revisiting the first page.
        outstanding = [
            q
            for q in ready
            if (browser_comparisons.path_result(q, report) or {}).get("state")
            != "field_match"
            # A check that cites a page does not settle a free-form question.
            # Keep seeking unvisited sources until the pair is withdrawn.
            if q.get("inquiry")
            or q in unresolved
            or not any(
                not record.get("retained") and record.get("checks")
                and all(record.get(k) == v for k, v in q.items())
                for record in followups.values()
            )
        ]
        return outstanding, followups

    def _track(self, item, samples, questions, candidates):
        seen = {s["page"] for s in samples if s["tab"] == item["tab"]}
        for link in candidates:
            page = sha256(link.encode()).digest()
            if page in seen:
                continue
            for question in questions:
                if question["recipient"] == observed_role(link, item["tab"], samples):
                    key = item["tab"], page, question["sender"], question["step"]
                    if question.get("handoff") or question.get("inquiry"):
                        key += (tuple(question["evidence"]),)
                    self.followups.setdefault(key, dict(question))
            # Only the first unvisited candidate is being prioritized.
            break

    def _select_views(self, item):
        # Protect the basis of an active second opinion before evicting
        # equivalent observations. Never preserve a superseded version.
        supporting = set()
        for q in self.followups.values():
            if q.get("challenge") and q.get("checks"):
                chain = set(q["evidence"]) | {q["returned"]}
                if not any(
                    s["evidence"] in chain and s["tab"] == item["tab"]
                    and s["page"] == item["page"] for s in self.samples
                ):
                    supporting.update(chain)
        return update_views(self.samples, item, supporting=supporting)

    def plan(self, case, prior, *, pending=(), comparisons=(), referrals=(), operations=(), peer_questions=None, lessons=(), refresh_lessons=None, case_questions=None, **values):
        if str(case) != self.case:
            raise AccessDenied("investigation_case_changed")
        item = interpret(self.case, **values)
        with self.lock:
            if self.closed:
                raise AccessDenied("investigation_stopped")
            if item["evidence"] in self.decisions:
                return self.decisions[item["evidence"]]
            review_revision = self.revision
            revision = self.tab_versions[item["tab"]]
            inquiry = self.audit_visits.get(item["tab"])
            earlier = sorted(self.routes.get(item["tab"], ()))
            seen = self.coverage.visited.get(item["tab"], set()) | {item["page"]}
            samples = self._select_views(item)
            last = next(
                (
                    s["routing"]["supervision"]["lead"]
                    for s in reversed(self.samples)
                    if (s["routing"] or {}).get("supervision", {}).get("lead")
                ),
                None,
            )

        def stale():
            return (
                self.closed
                or self.tab_versions[item["tab"]] != revision
                or self.revision != review_revision
            )

        timing_test = browser_timing.design(
            samples,
            lambda packet, cancelled: hermes_dispatch.request(
                self.queue, packet, cancelled
            ),
            stale,
            forensic=(lambda packet, cancelled: browser_timing.ask_forensic(
                self.reviews.root, packet, cancelled
            )) if self.reviews else None,
        )
        identity_assessments = None
        if self.queue and any(f["type"] == "identity_token" for f in item["facts"]):
            identity_assessments = token_review.decide(
                samples,
                lambda packet, cancelled: hermes_dispatch.request(self.queue, packet, cancelled),
                stale,
            )
        # Bind the historical question to a row of this fresh capture. Only the
        # row position survives in its protected orientation record.
        positions = [
            i for i, event in enumerate(item["reported_events"], 1)
            if operations and event.get("operation") and event["outcome"] == "success"
            and browser_sequences.operation_key(event) in operations
        ]
        if timing_test or identity_assessments or positions:
            planned = {}
            if positions:
                planned["operation_positions"] = positions
            if timing_test:
                planned["timing_test"] = timing_test
            if identity_assessments:
                planned["identity_assessments"] = identity_assessments
            item["routing"] = dict(supervision=planned)
            samples[-1] = dict(samples[-1], routing=item["routing"])
        peer_menu = []
        anchors = {} if peer_questions else None
        report = coordinate(self.case, samples, peer_menu=peer_menu, peer_anchors=anchors)
        peer_comparison = browser_peers.resume(peer_menu, anchors, peer_questions) if peer_questions else None
        if not peer_comparison and self.queue:
            peer_comparison = browser_peers.choose(
                peer_menu, lambda packet, cancelled: hermes_dispatch.request(self.queue, packet, cancelled), stale,
            )
        peer_timing = browser_peers.design_followup(
            samples, peer_comparison,
            lambda packet, cancelled: hermes_dispatch.request(self.queue, packet, cancelled), stale,
            forensic=(lambda packet, cancelled: browser_timing.ask_forensic(
                self.reviews.root, packet, cancelled
            )) if self.reviews else None,
        ) if self.queue and report["peer_activity"] else None
        from gabriel.identity import operation_review
        operation_assessments = operation_review.decide(
            report["event_questions"],
            lambda query, cancelled: hermes_dispatch.request(self.queue, query, cancelled),
            stale,
        ) if self.queue else []
        transfer_review = browser_delivery.decide(
            report["deliveries"],
            samples,
            lambda query, cancelled: hermes_dispatch.request(
                self.queue, query, cancelled
            ),
            stale,
        )
        gaps = [k for k, v in report["roles"].items() if not has_review(v)]
        with self.lock:
            if self.closed:
                raise AccessDenied("investigation_stopped")
            questions, projected = self._questions(report, samples)
        links = order_views(
            values["orientation"], report, item["tab"], questions=questions
        )
        options = list(
            dict.fromkeys(
                role
                for link in [*links, *earlier]
                if sha256(link.encode()).digest() not in seen
                and (role := observed_role(link, item["tab"], samples))
            )
        )
        # A past question may rank only an observed, unvisited destination.
        current_operations = [q["owner"] for q in report["event_questions"]
                              if q.get("outcome_change") and q["owner"] in options]
        relevant = list(dict.fromkeys(current_operations + [role for role in pending if role in options]))
        offered = [q for q in questions if q["recipient"] in options]
        for request in offered:
            if request["recipient"] not in relevant:
                relevant.append(request["recipient"])
        for question in report["event_questions"]:
            role = question["owner"]
            if (
                role in options
                and role not in relevant
                and (question.get("outcome_change") or item["evidence"] in question["evidence"])
            ):
                relevant.append(role)
        from gabriel.identity.route_learning import recommendation
        # Require an independent check before relying on a remembered handoff.
        disputed = list(dict.fromkeys(
            comparison["owner"] for comparison in report["comparisons"]
            if comparison["state"] == "disputed"
        ))
        relevant = list(dict.fromkeys([r for r in disputed if r in options] + relevant))
        preferred = (recommendation(lessons, last, options)
                     if not relevant and not report["alert_conflicts"] and not disputed else None)
        focus = "route"
        if not options:
            # A capture receipt by itself is never a reason to delegate to DFIR.
            kinds = {
                fact["type"] for fact in item["facts"] if fact["type"] != "artifact"
            }
            options = [
                role
                for role, row in report["roles"].items()
                if kinds.intersection(rules.ROLE_TYPES[role])
                and any(
                    run["executed"] and item["evidence"] in run["evidence"]
                    for run in [row["skill"], *row["additional_skills"]]
                )
            ]
            focus = "evidence" if options else "none"
        packet = dict(
            options=options,
            gaps=gaps,
            prior=prior,
            last=[last] if last else [],
            conflict=bool(report["alert_conflicts"] or disputed),
        )
        current_tests = [
            test for test in browser_timing.open_questions(report["timing_checks"])
            if item["evidence"] in test["evidence"]
        ]
        if current_tests:
            packet["timing"] = current_tests[0]["result"]
        for group in report["traces"]:
            if item["evidence"] in group["evidence"]:
                packet["trace_state"] = group["state"]
                packet["conflict"] |= group["state"] == "disputed"
                break
        transfers = hermes_dispatch.transfer_context(report["deliveries"], item["evidence"])
        if transfers:
            packet["transfer_context"] = transfers
            packet["conflict"] |= "disputed" in transfers
        for delivery in report["deliveries"]:
            link = delivery.get("identity_link")
            if link and item["evidence"] in link["evidence"]:
                packet["linked_use"] = link["state"]
                packet["conflict"] |= link["state"] == "conflict"
                if link["owner"] in options and link["owner"] not in relevant:
                    relevant.append(link["owner"])
                break
        if focus == "evidence":
            packet["evidence_only"] = True
            for test in current_tests:
                if test["owner"] in options and test["owner"] not in relevant:
                    relevant.append(test["owner"])
        mapping = browser_sequences.mapping_request(report, item["tab"])
        if (
            mapping
            and focus == "route"
            and not any(q.get("inquiry") for q in offered)
            and not packet["conflict"]
            and not report["deliveries"]
            and not report["traces"]
            and not any(q["state"] == "prompt_review" for q in report["priorities"])
        ):
            destinations = [r for r in options if r in field_review.MAPPING_ROLES]
            if destinations:
                packet["mapping"] = mapping[0]
                packet["conflict"] = mapping[0] == "conflict"
                packet["options"] = destinations
                relevant = destinations
                # Routine referrals remain queued. Only the current mapping
                # drives this decision, so do not bind it to unrelated reviews.
                offered = []
        if focus == "route" and "mapping" not in packet and "linked_use" not in packet and not offered and not packet["conflict"]:
            for token in report["token_reviews"]:
                if item["evidence"] not in token["evidence"]:
                    continue
                candidates = [role for role in options if role in token_review.ROUTES]
                if candidates:
                    packet["token_review"] = token["code"]
                    packet["options"] = candidates
                    relevant = [role for role in relevant if role in candidates]
                    followup = token.get("followup_owner")
                    if followup in candidates and followup not in relevant:
                        relevant.append(followup)
                break
        if relevant:
            packet["pending"] = relevant
        if comparisons and not transfers and "token_review" not in packet and "mapping" not in packet and focus == "route" and not packet["conflict"] and not offered:
            from gabriel.identity.device_inquiries import RESUME_CHECKS

            for code in comparisons:
                if code in RESUME_CHECKS and RESUME_CHECKS[code][0] in relevant:
                    packet["resume_check"] = code
                    break
        # Older routine returns must not suppress a new specialist question.
        outcomes = hermes_dispatch.feedback(
            q for q in projected.values()
            if q.get("inquiry") or q.get("returned") == item["evidence"]
        )
        if outcomes:
            packet["returns"] = outcomes
        referral = None
        resumed = None
        if focus == "route" and not packet["conflict"] and not (
            packet.keys() - {"options", "prior", "gaps", "pending", "last", "conflict"}
        ):
            from gabriel.identity.device_review import next_question

            if not offered and not questions and relevant:
                for check in report["event_questions"]:
                    if check.get("outcome_change") and check["owner"] == relevant[0]:
                        packet["outcome_change"] = check["outcome_change"]
                        break
            if referrals and self.reviews and not offered and not questions and "outcome_change" not in packet:
                from gabriel.identity.referral_memory import rebind
                candidate = rebind(self.case, samples, report, referrals, options)
                if candidate and (not relevant or relevant[0] == candidate['recipient']) and not any(
                    q.get("checks") and all(q.get(k) == v for k, v in candidate.items())
                    for q in projected.values()
                ):
                    resumed = next_question([candidate], report)
                    if resumed:
                        offered = [resumed]
                        relevant = packet["pending"] = relevant or [resumed["recipient"]]
            referral = next_question(offered, report)
            if referral:
                packet["question"] = referral["step"]
        continuing, recalled = False, {}
        peer_request = browser_peers.request(report, item["tab"])
        if (peer_request and focus == "route" and not offered and not packet["conflict"]
                and not any(q["state"] == "prompt_review" for q in report["priorities"])
                and not packet.keys() - {"options", "prior", "gaps", "pending", "last", "conflict"}):
            code = peer_request[0]
            targets = [r for r in options if r in field_review.PEER_CHECKS[code][1]]
            if targets:
                packet.pop("pending", None)
                relevant = []
                packet.update(peer_check=code, conflict=code == "disputed", options=targets)
        if focus == "route" and not questions and not offered and "peer_check" not in packet:
            packet, continuing, recalled = specialist_followups.rank_checks(
                packet, self.case, item, report, case_questions)
            if "pending" not in packet and ("role_signals" in packet or "cited_checks" in packet):
                relevant = []
        if focus == "route" and not relevant and not questions and not offered:
            packet = hermes_dispatch.with_preference(packet, preferred)
        routed = "cited_checks" in packet or "role_signals" in packet
        if routed:
            lead, check_basis = hermes_dispatch.review_decision(self.queue, packet, stale)
        else:
            lead = hermes_dispatch.request(
                self.queue, packet,
                stale if "reviewed_preference" in packet or disputed else
                lambda: self.closed or self.tab_versions[item["tab"]] != revision,
            ) if options else None
        # Retention and withdrawal can change during a local model request.
        # Read outside the room lock and discard the affected answer in full.
        if ("reviewed_preference" in packet and refresh_lessons is not None
                and not stale() and recommendation(refresh_lessons(),last,options) != preferred):
            lead = None
            packet.pop("reviewed_preference")
        with self.lock:
            if self.closed:
                raise AccessDenied("investigation_stopped")
            if offered:
                # A different tab may have replaced the evidence while the
                # supervisor was deciding. Do not use its stale preferences.
                from gabriel.identity.device_review import referrals as active_referrals

                current = list(
                    active_referrals(
                        {
                            r: result
                            for r, result in self.reviews.results.items()
                            if result["state"] == "ready"
                        }
                    )
                )
                parents = self.challenges.snapshot(self.followups.values())
                current.extend(self.inquiries.snapshot(self.report))
                current.extend(parents)
                current.extend(self.handoffs.snapshot(self.followups.values(), parents))
                self._resume_questions(current, samples, report)
                if resumed and not stale() and not current:
                    current.append(resumed)
                if not all(q in current for q in offered):
                    lead = None
                    relevant = []
                    offered = []
            if revision != self.tab_versions[item["tab"]] or (
                ("reviewed_preference" in packet or disputed or transfers or routed or referral or outcomes or timing_test or "peer_check" in packet or "outcome_change" in packet or "timing" in packet or "mapping" in packet or "token_review" in packet or "linked_use" in packet)
                and review_revision != self.revision
            ):
                lead = None
                relevant = []
                offered = []
            decision = dict(
                lead=lead,
                recipient=TRANSFER.get(lead),
                focus=focus,
                gaps=gaps,
                prior=prior,
                conflict=packet["conflict"],
            )
            if (
                inquiry
                and not stale()
                and inquiry["page"] == item["page"].hex()
                and self.audit_visits.get(item["tab"]) == inquiry
            ):
                decision["transfer_inquiry"] = inquiry
            if referral and referral in offered and not stale():
                decision["referral_basis"] = list(referral["evidence"])
                if resumed or any(
                    self.referral_bindings.get(s["evidence"]) == referral
                    and (s.get("routing") or {}).get("supervision", {}).get("resumed_referral")
                    for s in samples
                ):
                    decision["resumed_referral"] = True
                decision["specialist_question"] = dict(
                    sender=referral["sender"], step=referral["step"],
                    recipient=referral["recipient"],
                )
            if questions and not stale():
                choices = browser_comparisons.path_choices(questions)
                if choices:
                    decision["path_choices"] = choices
            if transfer_review and not stale():
                decision["transfer_review"] = transfer_review
            if "outcome_change" in packet:
                decision["operation_directed"] = True
            if positions and not stale():
                decision["operation_positions"] = positions
            if peer_timing and not stale():
                decision["peer_timing"] = peer_timing
            if peer_comparison and not stale():
                decision["peer_comparison"] = peer_comparison
            if operation_assessments and not stale():
                decision["operation_assessments"] = operation_assessments
            if identity_assessments and not stale():
                decision["identity_assessments"] = identity_assessments
            if timing_test and not stale():
                decision["timing_test"] = timing_test
            if "resume_check" in packet and not stale() and relevant:
                code = packet["resume_check"]
                decision["resume_check"] = code
                if code in token_review.RESUME_CHECKS:
                    _, source, field = token_review.RESUME_CHECKS[code]
                    decision["resume_question"] = f"Check {field} against fresh evidence from the {source}."
            if "token_review" in packet and not stale() and lead in packet["options"]:
                decision["token_review"] = packet["token_review"]
            if "peer_check" in packet and not stale() and lead in packet["options"]:
                decision["peer_check"] = packet["peer_check"]
                self.peer_bindings.setdefault(item["evidence"], peer_request)
            if "mapping" in packet and not stale() and lead in packet["options"]:
                decision["mapping"] = packet["mapping"]
            if routed and lead in packet["options"] and not stale():
                decision["check_routing"] = check_basis
                decision["check_owners"] = packet["options"]
                if continuing:
                    decision["continued_check"] = True
                if lead in recalled:
                    decision["resume_question"] = specialist_followups.QUESTIONS[recalled[lead][0]]
            if "reviewed_preference" in packet and not stale() and lead in options:
                decision["reviewed_preference"] = preferred
            if relevant:
                decision["pending"] = relevant
            if len(self.decisions) >= 256:
                raise AccessDenied("investigation_view_limit")
            if "linked_use" in packet and not stale() and lead and item["evidence"] not in self.decisions:
                decision["linked_use"] = packet["linked_use"]
                self.link_bindings[item["evidence"]] = link
            if "token_review" in decision and item["evidence"] not in self.decisions:
                self.token_bindings[item["evidence"]] = token
            if decision.get("continued_check") and item["evidence"] not in self.decisions:
                self.check_bindings[item["evidence"]] = specialist_followups.basis(
                    report, item["tab"], decision["check_owners"])
            if "mapping" in decision and item["evidence"] not in self.decisions:
                self.mapping_bindings[item["evidence"]] = mapping
            if "specialist_question" in decision and item["evidence"] not in self.decisions:
                self.referral_bindings[item["evidence"]] = referral
            if offered and item["evidence"] not in self.decisions:
                self.planned_questions[item["evidence"]] = offered
            return self.decisions.setdefault(item["evidence"], decision)

    def record(self, case, **values):
        if str(case) != self.case:
            raise AccessDenied("investigation_case_changed")
        item = interpret(self.case, **values)
        with self.lock:
            if self.closed:
                raise AccessDenied("investigation_stopped")
            existing = next(
                (s for s in self.samples if s["evidence"] == item["evidence"]), None
            )
            if existing:
                if existing["tab"] != item["tab"] or existing["page"] != item["page"]:
                    raise AccessDenied("investigation_source_changed")
                # A retry must not resurrect a discarded supervisor choice.
                accepted = (existing["routing"] or {}).get("supervision", {})
                if accepted.get("peer_check") and not self._current_peer(existing, self.report):
                    accepted = {}
                return [
                    link
                    for link in order_views(
                        dict(values["orientation"], supervision=accepted),
                        self.report,
                        item["tab"],
                    )
                    if link in self.routes[item["tab"]]
                ]
            if len({s["tab"] for s in self.samples} | {item["tab"]}) > 8:
                raise AccessDenied("investigation_tab_limit")
            samples = self._select_views(item)
            report = coordinate(self.case, samples)
            routes = self.routes[item["tab"]]
            questions, followups = self._questions(report, samples)
            orientation = values["orientation"]
            offered = self.planned_questions.pop(item["evidence"], ())
            plan = orientation.get("supervision", {})
            changed = plan.get("continued_check") and self.check_bindings.get(item["evidence"]) != (
                specialist_followups.basis(report, item["tab"], plan["check_owners"]))
            binding = self.mapping_bindings.get(item["evidence"])
            token = self.token_bindings.get(item["evidence"])
            link = self.link_bindings.get(item["evidence"])
            if (
                changed or (plan.get("reviewed_preference") and (
                    report["alert_conflicts"] or any(c["state"] == "disputed" for c in report["comparisons"])
                )) or (binding and binding != browser_sequences.mapping_request(report, item["tab"]))
                or (plan.get("peer_check") and not self._current_peer(item, report))
                or (token and token not in report["token_reviews"])
                or (link and not any(d.get("identity_link")==link for d in report["deliveries"]))
                or not all(q in questions for q in offered)
            ):
                orientation = dict(orientation, supervision={})
                item["routing"] = None
                samples[-1] = dict(samples[-1], routing=None)
                report = coordinate(self.case, samples)
            ordered = order_views(orientation, report, item["tab"], questions=questions)
            limit = 32 if item["tab"] in self.extended_leases else 20
            for link in ordered:
                if len(routes) < limit:
                    routes.add(link)
            candidates = [
                link
                for link in ordered
                if link in routes and link != orientation["source_url"]
            ]
            if self.reviews:
                self.followups = followups
                self._track(item, samples, questions, candidates)
            role = (
                observed_role(candidates[0], item["tab"], samples)
                if candidates
                else None
            )
            # Keep the reason at observation time. Only aggregate counts and
            # fixed role names may leave the navigation channel.
            checking_state = bool(
                candidates
                and history_route(candidates[0])
                and alert_followup(report, item["tab"])
            )
            item["routing"] = dict(
                **(item["routing"] or {}),
                alert_history=checking_state,
                observed=orientation.get("observed_link_count", item["links"]),
                eligible=len(candidates),
                missing_role=role
                if not checking_state
                and role
                and not has_review(report["roles"][role])
                else None,
            )
            report["sources"][-1]["routing"] = public_routing(item["routing"])
            self.revision += 1
            self.audit_visits.pop(item["tab"], None)
            self.tab_versions[item["tab"]] += 1
            self.samples = samples
            self.coverage.add(item)
            self.report = dict(
                report, revision=self.revision, view_coverage=self.coverage.summary()
            )
            if self.reviews:
                self.inquiries.submit(self.report)
                self.reviews.submit(self.report)
                self.challenges.submit(self.followups.values(), self.samples)
                self.handoffs.submit(self.followups.values(), self.samples)
            return [link for link in ordered if link in routes]

    def read(self, case, available):
        with self.lock:
            if (
                self.closed
                or str(case) != self.case
                or any(s["evidence"] not in available for s in self.samples)
            ):
                raise AccessDenied("investigation_source_unavailable")
            if self.report and self.reviews:
                advice = self.reviews.snapshot()
                advice["inquiries"] = self.inquiries.snapshot(self.report)
                advice["inquiry_pending"] = len(self.inquiries.pending)
                advice["inquiry_unavailable"] = sum(
                    v is None for v in self.inquiries.results.values()
                )
                advice["challenges"] = self.challenges.snapshot(self.followups.values())
                advice["decisions"] = list(self.challenges.decisions(self.followups.values()))
                advice["comparisons"] = browser_comparisons.assess(
                    advice["challenges"],
                    self.report["comparisons"],
                    self.samples,
                    self.report["comparisons_omitted"],
                )
                advice["handoffs"] = self.handoffs.snapshot(
                    self.followups.values(), advice["challenges"]
                )
                advice["handoff_pending"] = len(self.handoffs.pending)
                advice["handoff_unavailable"] = sum(
                    v is None for v in self.handoffs.results.values()
                )
                advice["challenge_pending"] = len(self.challenges.pending)
                advice["challenge_unavailable"] = sum(
                    v is None for v in self.challenges.results.values()
                )
                advice["followups"] = [dict(q) for q in self.followups.values()]
                used = bool(advice["inquiries"] or self.followups) or any(
                    row["state"] == "ready" for row in advice["results"].values()
                )
                return dict(self.report, device_reviews=advice, model_used=used or self.report["model_used"])
            return self.report

    def _current_peer(self, item, report):
        binding = self.peer_bindings.get(item["evidence"])
        return binding is not None and binding == browser_peers.request(report, item["tab"])

    def pending_routes(self, lease):
        """Refresh priorities between captures without waiting for another page."""
        tab = str(lease)
        with self.lock:
            self.tick_questions.pop(tab, None)
            self.audit_hints.pop(tab, None)
            if self.closed:
                raise AccessDenied("investigation_stopped")
            routes = self.routes.get(tab)
            if not self.report or not routes:
                return []
            questions, projected = self._questions(self.report, self.samples, arrival=False)
            # A reviewer may finish after the last capture. Refresh from the
            # committed samples without treating a queue poll as a page visit.
            if self.reviews and projected != self.followups:
                self.followups = projected
                self.challenges.submit(projected.values(), self.samples)
                self.handoffs.submit(projected.values(), self.samples)
            seen = self.coverage.visited.get(tab, set())
            # Do not expose a different lease's routes, questions or evidence.
            available = [
                url for url in sorted(routes)
                if sha256(url.encode()).digest() not in seen
            ]
            roles = {url: observed_role(url, tab, self.samples) for url in available}
            offered = {}
            # A receipt on another tab can reopen a question on the sender's
            # tab. Derive the hint anew so a withdrawn review cannot persist.
            here = {s["evidence"] for s in self.samples if s["tab"] == tab}
            for group in (*self.report.get("deliveries", ()), *self.report.get("token_reviews", ())):
                if group.get("later_attempt", {}).get("state") == "success":
                    continue
                owner = group.get("followup_owner")
                if owner and here.intersection(group["evidence"]):
                    for url in available:
                        if roles[url] == owner:
                            offered.setdefault(url, [])
            for check in self.report.get("event_questions", ()):
                if check.get("outcome_change"):
                    for url in available:
                        if roles[url] == check["owner"]:
                            offered.setdefault(url, [])
            for q in sorted(
                questions,
                key=lambda q: (
                    not q.get("inquiry"),
                    not q.get("handoff"),
                    not q.get("challenge"),
                    q["sender"] == q["recipient"],
                ),
            ):
                for url in available:
                    if roles[url] == q["recipient"]:
                        offered.setdefault(url, []).append(q)
            for role in browser_peers.missing_roles(self.report, tab, set(roles.values())):
                for url in available:
                    if roles[url] == role:
                        offered.setdefault(url, [])
            outstanding = specialist_followups.outstanding(self.report, tab, set(roles.values()))
            for url in available:
                if roles[url] in outstanding:
                    offered.setdefault(url, [])
            latest = next((s for s in reversed(self.samples) if s["tab"] == tab), None)
            if latest:
                decision = (latest.get("routing") or {}).get("supervision", {})
                lead = decision.get("lead")
                requested = self.referral_bindings.get(latest["evidence"])
                if requested not in questions or not decision.get("specialist_question"):
                    requested = None
                if lead or requested:
                    # A leaf page can nominate a previously discovered sibling.
                    # Do not resurrect an evidence-dependent request after withdrawal.
                    if decision.get("continued_check"):
                        current = lead in outstanding and self.check_bindings.get(latest["evidence"]) == (
                            specialist_followups.basis(self.report, tab, decision["check_owners"]))
                        if not current:
                            lead = None
                    elif decision.get("specialist_question"):
                        current = bool(requested and lead)
                        if not current:
                            lead = None
                    elif decision.get("linked_use"):
                        binding = self.link_bindings.get(latest["evidence"])
                        current = binding and any(d.get("identity_link")==binding for d in self.report["deliveries"])
                    elif decision.get("token_review"):
                        current = self.token_bindings.get(latest["evidence"]) in self.report["token_reviews"]
                    elif decision.get("operation_directed") or latest.get("operation_reviews"):
                        # Live comparison owners were offered above. A cached model
                        # preference on an audit page cannot nominate a sibling.
                        current = False
                    elif decision.get("peer_check"):
                        current = self._current_peer(latest, self.report)
                    elif decision.get("mapping"):
                        binding = self.mapping_bindings.get(latest["evidence"])
                        current = (
                            binding is not None
                            and lead in field_review.MAPPING_ROLES
                            and binding == browser_sequences.mapping_request(self.report, tab)
                        )
                    else:
                        current = lead not in decision.get("pending", ())
                    # Withdraw both nomination and ranking. An independent
                    # request for the same destination can still stand.
                    if self.decisions.get(latest["evidence"]) == decision and current:
                        for url in available:
                            if (
                                roles[url] == lead
                                and sha256(url.encode()).digest()
                                not in latest["candidates"]
                            ):
                                offered.setdefault(url, [])
                        offered = dict(
                            sorted(
                                offered.items(),
                                key=lambda entry: (
                                    not any(q.get("inquiry") for q in entry[1]),
                                    requested not in entry[1],
                                    roles[entry[0]] != lead,
                                ),
                            )
                        )
            if offered:
                binding = browser_delivery.audit_request(
                    self.report.get("deliveries", ()), self.samples, tab
                )
                if binding:
                    self.audit_hints[tab] = {
                        url: binding
                        for url in offered
                        if roles[url] == "identity_access"
                    }
                self.tick_questions[tab] = offered
            return list(offered)

    def authorize(self, lease, url):
        with self.lock:
            if self.closed or url not in self.routes.get(str(lease), ()):
                raise AccessDenied("investigation_route_not_observed")
            tab = str(lease)
            self.audit_visits.pop(tab, None)
            binding = self.audit_hints.get(tab, {}).pop(url, None)
            if (
                binding
                and browser_delivery.audit_request(
                    self.report["deliveries"], self.samples, tab
                )
                == binding
            ):
                self.audit_visits[tab] = dict(
                    page=sha256(url.encode()).hexdigest(), binding=binding
                )
            offered = self.tick_questions.get(tab, {}).pop(url, [])
            if offered:
                current, _ = self._questions(self.report, self.samples, arrival=False)
                self._track({"tab": tab}, self.samples, [q for q in offered if q in current], [url])

    def close(self):
        with self.lock:
            self.closed = True
            if self.reviews:
                self.inquiries.cancel()
                self.reviews.cancel()
                self.challenges.cancel()
                self.handoffs.cancel()
            self.followups.clear()
            self.planned_questions.clear()
            self.tick_questions.clear()
            self.audit_hints.clear()
            self.audit_visits.clear()
            self.routes.clear()
            self.extended_leases.clear()
            self.coverage = ViewCoverage()
            self.decisions.clear()
            self.check_bindings.clear()
            self.peer_bindings.clear()
            self.mapping_bindings.clear()
            self.token_bindings.clear()
            self.link_bindings.clear()
            self.referral_bindings.clear()
            self.samples = []
            self.report = None
