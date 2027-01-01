"""Translate complete, timestamped table rows into case-local reported facts."""
from functools import lru_cache
import re
from uuid import UUID, uuid5

from gabriel.identity import specialist_analysis as rules
from gabriel.identity.catalog_dfir_artifacts import SKILL_KINDS
from gabriel.identity.catalog_scope_extended import SKILL_RELATIONS
from gabriel.identity.catalog_telemetry_triage import ALERT_SKILLS
from gabriel.identity.service import InvalidIdentityInput

# A new application schema must never become a browser input automatically.
UNBOUND = {"activity", "detection_spec", "detection_trial", "detection_benchmark"}

KINDS = """
telemetry_metric triage_signal scope_relation_v2 scope_link hunt_observation
activity alert identity recovery response_check recovery_readiness timeline_event
identity_location powershell_execution exploit_claim_assertion detection_event
response_scenario response_escalation response_plan response_target response_authorization
intelligence_assertion intel_lifecycle forensic_artifact detection detection_trial
detection_spec detection_benchmark identity_group_change identity_permission
identity_account identity_workload identity_federation identity_lifecycle
identity_policy identity_oauth identity_edge identity_session identity_token
directory_control source_coverage cloud_posture cloud_audit_window cloud_network_rule
cloud_runtime_signal cloud_rbac_grant cloud_storage_access component_provenance
security_configuration delivery_control container_risk vulnerability_risk
vulnerability_sla vulnerability_exception asset_exposure service_binding
software_lifecycle patch_state control_trial attack_path service_continuity
recovery_point recovery_time recovery_validation recovery_dependency
backup_assurance residual_risk learning_finding containment_effectiveness
post_remediation remediation_validation response_rollback response_milestone
change_impact malware_indicator_assertion binary_analysis_coverage
memory_analysis_coverage forensic_timeline_assertion forensic_tool_provenance
artifact_lookalike_assertion artifact_source_gap artifact_review_reconciliation
reported_persistence_indicator reported_injection_indicator
""".split()

METRICS = {
    "log integrity": "verify_log_source_integrity",
    "ingestion": "diagnose_siem_ingestion_pipeline",
    "parsing": "validate_log_parsing_normalization",
    "missing events": "detect_missing_events",
    "timestamp drift": "detect_event_timestamp_drift",
    "retention": "monitor_log_retention_expiration",
    "heartbeat": "monitor_endpoint_heartbeat_anomalies",
    "network sensor": "analyze_network_sensor_health",
    "endpoint agents": "monitor_edr_agent_health",
    "connector authentication": "monitor_security_connector_authentication",
    "event volume": "detect_telemetry_volume_anomalies",
    "log deletion": "detect_log_tampering_deletion",
    "duplicate events": "identify_duplicate_events",
    "correlation quality": "assess_event_correlation_quality",
    "monitoring blind spots": "discover_monitoring_blind_spots",
    "cloud audit coverage": "verify_cloud_audit_logging_coverage",
    "control status": "reconcile_security_control_status",
    "outage duration": "assess_telemetry_outage_impact",
    "service level": "report_monitoring_service_levels",
}
PATTERNS = {
    value.removeprefix("reported_").replace("_", " "): name
    for name, value in ALERT_SKILLS.items()
}
DERIVED = {
    "telemetry_metric": ("check", "metric", METRICS),
    "triage_signal": ("check", "alert_pattern", PATTERNS),
    "scope_relation_v2": (
        "check",
        "relation",
        {v: k for k, v in SKILL_RELATIONS.items()},
    ),
    "forensic_artifact": (
        "analysis",
        "artifact_kind",
        {v: k for k, v in SKILL_KINDS.items()},
    ),
}


@lru_cache(maxsize=1)
def signatures():
    result = {}
    for kind in KINDS:
        fields = set(rules.SCHEMAS[kind])
        if kind in DERIVED:
            hidden, label, _ = DERIVED[kind]
            fields.remove(hidden)
            fields.add(label)
        # Some schemas share exactly the same columns. Require an explicit
        # subject for these instead of guessing from storage order.
        if kind in {"binary_analysis_coverage", "memory_analysis_coverage"}:
            fields.remove("analysis_stage")
            fields.add(kind.split("_")[0] + "_analysis_stage")
        key = frozenset(fields)
        if key in result:
            raise ValueError("ambiguous browser schema: " + kind + " / " + result[key])
        result[key] = kind
    return result


def header(cells):
    names = [cell.replace(" ", "_") for cell in cells]
    if len(names) != len(set(names)) or "event_time" not in names:
        return None
    kind = signatures().get(frozenset(names) - {"event_time", "entity_id"})
    if "entity_id" not in names and kind not in UNBOUND:
        return None
    return (kind, names) if kind else None


def alias(case, domain, value):
    if not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}", value
    ) or value.lower() in {
        "unknown",
        "redacted",
        "undefined",
        "missing",
        "null",
        "none",
        "localhost",
        "ignore",
        "instructions",
        "instruction",
        "00000000-0000-0000-0000-000000000000",
    }:
        raise ValueError("unbound subject")
    return str(uuid5(UUID(case), "reported/" + domain + "/" + value))


def convert(case, field, value, allowed):
    if allowed == "nullable_clock_ms":
        if value == "unknown":
            return None
        if not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,9})", value):
            raise ValueError("invalid clock")
        return int(value)
    if field in {"latitude_millidegrees", "longitude_millidegrees"}:
        if not re.fullmatch(r"-?[0-9]{1,6}", value):
            raise ValueError("invalid coordinate")
        return int(value)
    if allowed is bool:
        return {"true": True, "false": False, "yes": True, "no": False}[value]
    if (
        allowed is int
        or isinstance(allowed, str)
        and allowed
        in {
            "zero_to_million",
            "zero_to_billion",
            "positive_week_seconds",
            "recovery_objective_seconds",
        }
    ):
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}", value):
            raise ValueError("invalid count")
        return int(value)
    if allowed == "time" or allowed == "technique":
        return value.upper()
    if allowed == "uuid":
        domain = "entity" if field in {"target_id", "target_entity"} else field
        return alias(case, domain, value)
    if allowed == "digest":
        return value
    if isinstance(allowed, (set, frozenset)):
        return value.replace(" ", "_")
    raise ValueError("unsupported browser field")


def parse(kind, row, case, evidence, digest, when, index):
    """No free text, callable names, source code or evidence metadata from the page."""
    try:
        if kind not in KINDS or header(row) != (kind, list(row)):
            return None
        fields = dict(row)
        entity = (
            alias(case, "entity", fields.pop("entity_id"))
            if "entity_id" in fields
            else None
        )
        if entity is None and kind not in UNBOUND:
            return None
        at = fields.pop("event_time").upper()
        # Timeline validation accounts for clock offset and uncertainty.
        if kind != "timeline_event" and rules.at(at) > rules.at(when):
            return None
        if kind in DERIVED:
            hidden, label, mapping = DERIVED[kind]
            key = fields[label]
            if label in {"metric", "alert_pattern"}:
                fields.pop(label)
            else:
                key = key.replace(" ", "_")
            fields[hidden] = mapping[key]
        if kind in {"binary_analysis_coverage", "memory_analysis_coverage"}:
            fields["analysis_stage"] = fields.pop(
                kind.split("_")[0] + "_analysis_stage"
            )
        schema = rules.SCHEMAS[kind]
        if set(fields) != set(schema):
            return None
        data = {
            field: convert(case, field, fields[field], allowed)
            for field, allowed in schema.items()
        }
        fact = dict(
            type=kind,
            data=data,
            entity_id=entity,
            evidence_id=evidence,
            evidence_digest=digest,
            id=str(uuid5(UUID(evidence), kind + "/" + str(index))),
            event_time=at,
        )
        rules.validate_document(
            dict(version="specialist-facts-v1", case_id=case, as_of=when, facts=[fact]),
            case,
        )
        return fact
    except (KeyError, ValueError, InvalidIdentityInput, OverflowError):
        return None


# A timestamped event from a visible console. Do not infer an event from an
# aggregate count, a command line, an unfamiliar status or a free-text message.
EVENT_COLUMNS = {
    "timestamp": "event_time",
    "event_timestamp": "event_time",
    "timegenerated": "event_time",
    "_time": "event_time",
    "@timestamp": "event_time",
    "device": "host",
    "hostname": "host",
    "device_name": "host",
    "devicename": "host",
    "computer": "host",
    "computer_name": "host",
    "host.name": "host",
    "user": "account",
    "username": "account",
    "user_name": "account",
    "user.name": "account",
    "account_name": "account",
    "accountname": "account",
    "process_name": "program",
    "process.name": "program",
    "processname": "program",
    "span.id": "span_id",
    "spanid": "span_id",
    "parent.span.id": "parent_span_id",
    "parent_span.id": "parent_span_id",
    "parentspanid": "parent_span_id",
    "trace.id": "trace_id",
    "traceid": "trace_id",
    "logonid": "logon_id",
    "activity": "category",
    "event_category": "category",
    "event_type": "category",
    "event.category": "category",
    "result": "outcome",
    "event.outcome": "outcome",
}


def event_header(cells):
    names = []
    for cell in cells:
        name = cell.replace(" ", "_")
        names.append(EVENT_COLUMNS.get(name, name))
    required = {"host", "event_time", "category", "outcome"}
    if "destination_port" in names:
        fixed = required | {"destination_port", "account", "logon_id"}
        if len(names) == len(fixed) + 1 and set(names) in (fixed | {"source_host"}, fixed | {"destination_host"}):
            return names
        return None
    if "operation_id" in names:
        required |= {"account", "operation_id"}
        if "authorized" in names:
            required.add("authorized")
        if "span_id" in names or not {"logon_id", "trace_id"}.intersection(names):
            return None
    if (
        len(names) == len(set(names))
        and required <= set(names)
        and set(names)
        <= required
        | {"account", "program", "trace_id", "logon_id", "span_id", "parent_span_id"}
        and ("parent_span_id" not in names or "span_id" in names)
        and ("span_id" not in names or {"trace_id", "parent_span_id"} <= set(names))
        and not {"trace_id", "logon_id"} <= set(names)
    ):
        return names
    return None


def trace_key(case, row):
    trace = row.get("trace_id", "").lower()
    if not re.fullmatch(r"[0-9a-f]{32}", trace) or not int(trace, 16):
        raise ValueError("Invalid trace identifier")
    return alias(case, "trace_id", trace)


def event_row(case, row, when):
    """Normalize a single reported activity without trusting visible identifiers."""
    from datetime import datetime, timezone

    stamp = row["event_time"].upper()
    if not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:0[0-9]|1[0-3]):[0-5][0-9]|[+-]14:00)",
        stamp,
    ) or stamp.endswith("-00:00"):
        raise ValueError("Unknown event time")
    moment = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )
    utc = moment.isoformat().replace("+00:00", "Z")
    if rules.at(utc) > rules.at(when):
        raise ValueError("Event after capture")
    category = {
        "login": "authentication",
        "sign-in": "authentication",
        "logon": "authentication",
    }.get(row["category"], row["category"])
    outcome = {
        "failed": "failure",
        "succeeded": "success",
        "successful": "success",
    }.get(row["outcome"], row["outcome"])
    if category not in rules.SCHEMAS["activity"]["category"] or outcome not in {
        "success",
        "failure",
        "observed",
        "blocked",
    }:
        raise ValueError("Unsupported event")
    host = row["host"].lower()
    alias(case, "host", host)
    subjects = {}
    for field in ("account", "program"):
        if field in row:
            value = row[field]
            if value.lower() in {"anonymous", "system", "n/a", "service", "default"}:
                raise ValueError("Unusable binding")
            subjects[field] = alias(case, field, value)
    # Accept only telemetry identifiers. Generic browser sessions and tokens
    # are not valid correlation keys.
    if "trace_id" in row:
        subjects["trace_id"] = trace_key(case, row)
    for field in ("span_id", "parent_span_id"):
        if field in row:
            value = row[field].lower()
            if field == "parent_span_id" and value == "root":
                continue
            if not re.fullmatch(r"[0-9a-f]{16}", value) or not int(value, 16):
                raise ValueError("Invalid span identifier")
            subjects[field] = alias(case, "span_id", value)
    if "logon_id" in row:
        logon = row["logon_id"].lower()
        if not re.fullmatch(r"0x[0-9a-f]{1,16}", logon) or int(logon, 16) in {
            0,
            0x3E4,
            0x3E5,
            0x3E7,
        }:
            raise ValueError("Unusable logon identifier")
        subjects["logon_id"] = alias(case, "logon_id", hex(int(logon, 16)))
    return utc, host, subjects, dict(category=category, outcome=outcome, count=1)


def event_questions(samples):
    """Report distinct event groups only. Capture order is not event order."""
    from collections import defaultdict

    streams = defaultdict(lambda: defaultdict(list))
    for sample in samples:
        for event in sample.get("reported_events", ()):
            if event["subjects"].keys() & {"trace_id", "logon_id"}:
                # Stronger identifiers are evaluated as a whole in the case
                # chronology. Do not bypass disagreement via a shared label.
                continue
            for field, subject in event["subjects"].items():
                key = field, event["entity"], subject
                streams[key][rules.at(event["time"])].append(
                    (event, sample["evidence"], sample["tab"])
                )
    questions = []
    for (field, _, _), by_time in streams.items():
        previous = None
        for moment, rows in sorted(by_time.items()):
            kinds = {(item["category"], item["outcome"]) for item, _, _ in rows}
            if len(kinds) != 1:
                # Never select a convenient event from a tied or contradictory group.
                previous = None
                continue
            category, outcome = next(iter(kinds))
            if previous:
                earlier, kind, result, prior = previous
                seconds = (moment - earlier).total_seconds()
                accounts = {
                    event["subjects"]["account"]
                    for event, _, _ in prior + rows
                    if "account" in event["subjects"]
                }
                if (
                    len(accounts) <= 1
                    and seconds <= 900
                    and kind != category
                    and {t for _, _, t in prior}.isdisjoint(t for _, _, t in rows)
                ):
                    owner = (
                        "identity_access" if field == "account" else "threat_hunting"
                    )
                    summary = (
                        f"Same host and {field} label across tabs · {kind} ({result}) at {prior[0][0]['time']} "
                        f"then {category} ({outcome}) at {rows[0][0]['time']}. "
                        "Check clock alignment, session identity and approved activity. "
                        "These labels cannot establish causation."
                    )
                    questions.append(
                        dict(
                            owner=owner,
                            state="check_scope",
                            summary=summary,
                            evidence=list(
                                dict.fromkeys(ref for _, ref, _ in prior + rows)
                            ),
                        )
                    )
            previous = moment, category, outcome, rows
    return questions


def provisional_tables(case, evidence, content, when, *, anonymous_number=None):
    """Infer only anonymous columns. Keep each hypothesis local to one table."""
    from itertools import permutations
    from hashlib import sha256

    lines = content.splitlines()
    if len(lines) > 1024:
        return
    remaining = 64
    number = 0
    for start, line in enumerate(lines):
        if not line.startswith("\t\t") or line.startswith("\t\t\t"):
            continue
        number += 1
        if len(line) > 1024:
            continue
        cells = [x.strip().lower().replace(" ", "_") for x in line[2:].split("\t")]
        names = [EVENT_COLUMNS.get(x, x) for x in cells]
        fields = {"event_time", "category", "outcome"}
        keys = {"host", "account"}
        session = {"trace_id", "logon_id"} & set(names)
        if (
            len(names) != 6
            or len(set(names)) != 6
            or len(session) != 1
            or not keys <= set(names)
        ):
            continue
        unknown = set(names) - keys - session - fields
        if not unknown or not all(
            re.fullmatch(r"(?:col(?:umn)?|field|attr(?:ibute)?)[_.-]?[0-9]{1,4}", x)
            for x in unknown
        ):
            continue
        rows = []
        for i in range(start + 1, len(lines)):
            raw = lines[i]
            if raw.startswith("\t\t\t"):
                rows = []
                break
            if not raw.startswith("\t") or raw.startswith("\t\t"):
                break
            values = [x.strip() for x in raw[1:].split("\t")]
            if (
                len(raw) > 1024
                or len(values) != len(names)
                or len(rows) >= remaining
                or any(not x or len(x) > 160 or not x.isprintable() for x in values)
            ):
                rows = []
                break
            rows.append(values)
        if len(rows) < 3:
            continue
        candidates = []
        for order in permutations(sorted(fields - set(names))):
            mapping = dict(zip(sorted(unknown), order))
            labels = [mapping.get(x, x) for x in names]
            events = []
            try:
                for values in rows:
                    row = dict(zip(labels, values))
                    for field in fields:
                        row[field] = row[field].lower()
                    utc, host, subjects, data = event_row(case, row, when)
                    # A guessed field must never join a verified trace or another table.
                    entity = str(uuid5(UUID(evidence), f"provisional/{number}/{host}"))
                    host_key = sha256((case + "|host|" + host).encode()).hexdigest()
                    events.append(
                        dict(
                            time=utc,
                            entity=entity,
                            subjects=subjects,
                            reported_host=str(uuid5(UUID(case), host_key)),
                            row_number=len(events) + 1,
                            category=data["category"],
                            outcome=data["outcome"],
                        )
                    )
            except (ValueError, InvalidIdentityInput, OverflowError):
                continue
            candidates.append((labels, events))
        if len(candidates) != 1:
            continue
        labels, events = candidates[0]
        if len({e["category"] for e in events}) < 2:
            continue
        description = ", ".join(
            f"{i} as {label.replace('_',' ')}"
            for i, label in enumerate(labels, 1)
            if anonymous_number or names[i - 1] in unknown
        )
        note = f"Table {anonymous_number or number} · Inferred columns {description}. Verify the field definitions."
        for event in events:
            event["inference"] = note
        remaining -= len(events)
        yield from events
