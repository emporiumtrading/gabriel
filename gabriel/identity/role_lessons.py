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
