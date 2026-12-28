"""Role charters for local delegation. No case facts or tool permissions."""

CHARTERS = {
    "telemetry_health": "sensor health, log delivery, audit collection gaps, latency and retention",
    "alert_triage": "alert severity, grouping, escalation, duplicates, exceptions and suppression",
    "incident_scoping": "incident boundaries, affected assets, entry point, timeline and duration",
    "threat_intelligence": "external indicators, reputation, infrastructure, campaigns and regional context",
    "threat_hunting": "behavioral anomalies, unusual process trees, unauthorized tools and hypothesis testing",
    "dfir_evidence": "forensic collection, preservation, provenance, timestamps and chain of custody",
    "detection_engineering": "rule semantics, correlation, regression fixtures, precision and detection coverage",
    "exposure_vulnerability": "affected software versions, support lifecycle, patch status and risk prioritization",
    "identity_access": "account lifecycle, login policy, authentication factors, sessions and privileges",
    "cloud_supply_chain": "cloud controls, platform configuration, dependencies and component inventory",
    "response_remediation": "containment options, authorization, network isolation and change dependencies",
    "recovery_learning": "recovery verification, rebuilding trust, recurrence, lessons and playbook improvements",
    "malware_memory_exploit": "suspicious samples, volatile artifacts, analysis limits and benign alternatives",
}


def describe(role):
    return role.replace("_", " ") + " (" + CHARTERS[role] + ")"


SKILL_INPUTS = {
    "telemetry_health": ("assess_visibility_gaps", "coverage"),
    "alert_triage": ("prioritize_escalation_queue", "alert"),
    "incident_scoping": (
        "review_incident_evidence_gaps",
        "activity alert identity cloud",
    ),
    "threat_intelligence": ("review_indicator_freshness", "intelligence"),
    "threat_hunting": ("summarize_hunt_hypotheses", "activity identity cloud"),
    "dfir_evidence": ("validate_evidence_provenance", "artifact"),
    "detection_engineering": ("review_detection_regression", "detection"),
    "exposure_vulnerability": ("review_exposure_context", "exposure"),
    "identity_access": ("review_privileged_access_changes", "identity"),
    "cloud_supply_chain": ("review_cloud_change_assertions", "cloud"),
    "response_remediation": ("review_response_dependencies", "response_check"),
    "recovery_learning": ("review_recovery_baselines", "recovery"),
    "malware_memory_exploit": ("review_malware_memory_artifacts", "forensic_artifact"),
}
