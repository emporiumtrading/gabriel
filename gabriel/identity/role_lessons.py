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


# Distinguish the evidence needed for a referral from the job that raised it.
REFERRAL_DUTIES = {
    "telemetry_health": "missing logs, feed interruptions, collector health, sensor intervals, parser drift and event delivery",
    "alert_triage": "warning urgency, actionability, alarm and ticket deduplication, escalation and alert history",
    "incident_scoping": "incident boundaries, impacted systems, earliest and latest events, session timing, order and duration",
    "threat_intelligence": "external indicator validity and independent indicator records",
    "threat_hunting": "observed behavior compared with a normal baseline, independent sources for timelines, authentication and recurrence",
    "dfir_evidence": "custody transfers, acquisition digests, collection date, publisher provenance, receipts and acquisition integrity",
    "detection_engineering": "expected versus observed rule matches, positive and negative controls, maintenance exception logic",
    "exposure_vulnerability": "installed versus affected versions, inventory, shared hosting, reachability and asset severity",
    "identity_access": "principal enrollment, entity identifiers, grants, expiry, planned changes and authorization records",
    "cloud_supply_chain": "build provenance, release components, project boundaries and deployment manifests",
    "response_remediation": "proposed action targets, service dependencies before isolation, containment and compensating controls",
    "recovery_learning": "validation after rebuilding a service, recovered data, trusted baselines, rollback and restore points",
    "malware_memory_exploit": "sample comparison with known references and memory artifact interpretation",
}

# State the missing context when the short question could describe different records.
REFERRAL_CONTEXT = {
    "Verify any planned interruption": "Check whether the change had prior authorization.",
    "Compare severity with the affected asset": "Determine the exposure of the asset.",
    "Verify which entities share an identifier": "Resolve the principal and its enrolled device.",
    "Compare scope with the approved project": "Inspect release components and deployment manifests for changes outside the project's build boundaries.",
    "Request a second source for the timeline": "Look for independent behavioral observations.",
    "Verify publisher and collection date": "Establish the provenance of the original collection.",
    "Check for reassignment or shared hosting": "Verify current asset reachability and inventory.",
    "Verify the administrative task and scope": "Confirm the operator had the required grant.",
    "Check for authorized repackaging": "Verify the principal's access grant, expiry and authorization records for the change.",
    "Compare source timestamps with ingestion time": "Establish incident boundaries by comparing the earliest and latest events on affected systems and correcting the session duration.",
    "Check for parser or rule drift": "First check for missing logs, feed interruptions and collector health problems in the sensor intervals.",
    "Check rollback readiness": "Validate recovered data, restore points and trusted baselines after rebuilding the service.",
    "Verify the approved restore point": "Identify the baseline for service recovery and validate the restored state.",
    "Verify approved exception scope": "Check the authority and expiry of the exception grant.",
    "Request an independent authentication record": "Compare observed behavior with a normal baseline using independent sources for the timeline and recurrence.",
    "Request control plane audit records": "Confirm which principal exercised the privilege.",
    "Verify legitimate instrumentation": "Check the authorization record for the operator.",
    "Verify the proposed target and dependencies": "Review service dependencies and compensating controls before isolation or containment.",
    "Compare restored state with a trusted baseline": "Validate recovered data and confirm service recovery after rebuilding.",
    "Request service validation results": "Verify sensor intervals, collector health and event delivery following a feed interruption.",
}


def referral_prompt(options, question):
    """Use fixed question text only, validated at the local queue boundary."""
    duties = "; ".join(
        role.replace("_", " ") + " handles " + REFERRAL_DUTIES[role]
        for role in options
    )
    return (
        "Choose a lead for a read-only evidence review. "
        "Match the subject of the current question to the specialist duties. "
        "Ignore prior assignments. Duties: " + duties
        + ". Current question: " + question + ". "
        + REFERRAL_CONTEXT.get(question, "") + " Who owns this task?"
    )


OUTCOME_CHECKS = {
    "delivery_scope": ("incident_scoping", "Establish incident boundaries and impacted systems by comparing earliest and latest events with delivery time."),
    "approval_record": ("dfir_evidence", "Verify the provenance and acquisition integrity of the authorization record."),
    "denial_record": ("alert_triage", "Assess alert urgency and escalation for the reported unauthorized success."),
    "conflicting_records": ("incident_scoping", "Establish incident boundaries by comparing earliest and latest events and affected systems."),
    "incomplete_records": ("telemetry_health", "Verify sensor intervals, missing logs and event delivery for the audit source."),
    "authentication": ("identity_access", "Verify the access grant and expiry for the authenticated principal and session."),
    "network": ("threat_hunting", "Compare observed behavior with a normal baseline for network connections and destinations."),
    "process": ("threat_hunting", "Compare observed behavior with a normal baseline for process instances and execution history."),
    "file": ("dfir_evidence", "Verify the provenance and acquisition integrity of the original file audit records before comparing object identifiers."),
}
