"""Shared field verification vocabulary for local routing."""

# Offer independent sources for a tentative interpretation. Only normalized
# role and state names can enter the supervisor queue.
MAPPING_ROLES = ("dfir_evidence", "threat_hunting", "telemetry_health")
MAPPING_GUIDANCE = {
    "unverified": "The column meanings are tentative. Seek labeled original events or a source schema.",
    "partial": "Only some inferred events matched. Seek another labeled record for the remaining steps.",
    "conflict": "An original record contradicts the tentative interpretation. Seek the source schema or original records to reconcile the disagreement.",
}


# Persist only the open question. A later grant must rediscover the
# destinations, event identifiers and source records independently.
RESUME_FIELDS = {
    "activitySchema": ("telemetry_health", "source schema", "column meaning"),
    "activityRecord": ("dfir_evidence", "original activity record", "event outcome"),
    "activityLog": ("threat_hunting", "event log", "event sequence"),
}


def open_fields(report):
    groups = (report.get("incident_brief") or {}).get("sequences", ())
    if any(g.get("mapping_check") in MAPPING_GUIDANCE for g in groups):
        return RESUME_FIELDS
    return {}
