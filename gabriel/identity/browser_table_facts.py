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
