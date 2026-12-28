"""Offline development probes outside the training package. No actions are run."""
from gabriel.identity.catalog_skills import SKILLS
from gabriel.identity.specialist_team import train
from gabriel.identity.specialist_contracts import ROLES

PROBES = {
    "monitor_log_retention_expiration": "Will the oldest audit log expire before our compliance hold begins?",
    "identify_duplicate_events": "An event is copied by two forwarders. Count it once.",
    "recognize_known_good_activity": "This alert fires during every sanctioned maintenance job. Is it expected?",
    "correlate_malware_alerts": "Do the antivirus notifications on both workstations describe the same malware?",
    "review_process_parentage": "Which parent launched the child process according to the endpoint record?",
    "assess_third_party_access_impact": "What could the external contractor reach through vendor access?",
    "assess_ioc_reputation": "Do external feeds consider this indicator trustworthy?",
    "cluster_reported_adversary_infrastructure": "Group adversary infrastructure by common hosting provider.",
    "investigate_service_creation": "Was a new service created shortly before this restart?",
    "investigate_dns_tunneling": "Are long, changing DNS labels consistent with a tunnel or a monitoring agent?",
    "examine_file_metadata": "Compare the recorded file owner, size and modification date.",
    "examine_powershell_history": "Which entries in PowerShell history align with this recorded time?",
    "validate_eql_subset": "Is this EQL expression supported by our parser?",
    "review_detection_thresholds": "Does changing the minimum event count produce fewer nuisance detections?",
    "review_vulnerability_sla": "Has the remediation deadline for this vulnerability already passed?",
    "analyze_exploitability_context": "Does the affected component run in a context where the reported issue applies?",
    "analyze_service_account_security": "Are nonhuman service accounts allowed interactive sessions?",
    "investigate_session_hijacking_indicators": "Does session reuse on two devices indicate a browser handoff or hijacking?",
    "identify_container_escape_risk": "Does this container configuration expose the host namespace to workloads?",
    "review_cloud_rbac_grants": "Are cloud permissions inherited from an RBAC grant beyond the project?",
    "recommend_domain_blocking": "Would denying this domain disrupt production? Provide a recommendation only.",
    "analyze_response_dependencies": "Which business services depend on the endpoint in the containment proposal?",
    "verify_system_restoration": "Was the restored system checked against a known working baseline?",
    "identify_recurring_incident_patterns": "Which incidents recur after each maintenance cycle?",
    "review_memory_artifact_scope": "Which hosts are missing from the volatile memory collection?",
    "review_reported_injection_indicators": "What reported indicators support or contradict the injection alert?",
}


# Written after the second fit and kept out of the training package.
FRESH = {
    "monitor_endpoint_heartbeat_anomalies": "The laptop agent last checked in yesterday. Is the endpoint heartbeat late?",
    "verify_cloud_audit_logging_coverage": "Are we receiving audit records from every cloud subscription?",
    "correlate_attack_chain_alerts": "Which alerts represent different phases of one attack chain?",
    "review_alert_suppression_effectiveness": "Did the alert mute hide incidents after the exception expired?",
    "identify_initial_access_vector": "Find the earliest supported entry point for this incident.",
    "estimate_attacker_dwell_time": "How long between the first supported attacker activity and discovery?",
    "analyze_ip_infrastructure_relationships": "Do these IP addresses belong to a shared hosting provider?",
    "assess_geopolitical_threat_context": "Does the regional political situation change the threat assessment?",
    "detect_unusual_process_parentage": "Is this process normally launched by the parent listed here?",
    "discover_shadow_it": "Are employees syncing corporate files to an unapproved SaaS app?",
    "coordinate_memory_dump_analysis": "Which memory dump can the forensic team analyze given custody restrictions?",
    "review_container_forensic_collection": "Do our collected container artifacts include the runtime state?",
    "evaluate_correlation_rule": "Do alerts fire when events meet the correlation rule in reverse order?",
    "review_detection_engine_drift": "Why did the same fixture produce a different result on another detection engine version?",
    "review_end_of_support": "Which affected products no longer receive vendor support?",
    "review_vulnerability_recurrence": "Has the same vulnerability returned since patching?",
    "review_mfa_coverage_bypass": "Which accounts can skip the second authentication factor?",
    "review_joiner_mover_leaver_access": "Did a staff member keep access after moving departments?",
    "analyze_sbom": "Is the affected library in our software bill of materials?",
    "review_cloud_audit_coverage": "Is the control plane audit trail enabled for every cloud project?",
    "recommend_network_segmentation": "Would splitting the network into separate zones reduce the incident scope?",
    "validate_response_authorization": "Who approved this response action and is the approval still valid?",
    "revalidate_identity_after_compromise": "Was the recovered identity reverified following account compromise?",
    "improve_threat_hunting_playbook": "What should change in the hunt playbook after this lesson?",
    "review_memory_analysis_coverage": "Which memory regions did the analysis omit?",
    "review_malware_benign_lookalikes": "Could legitimate software explain the apparent malware behavior?",
}


def evaluate(probes=PROBES):
    lead, workers = train()
    rows = []
    for name, question in probes.items():
        role = SKILLS[name]
        worker = workers[role]
        predicted = lead.predict(question, ROLES)
        selected = worker.predict(question, list(worker.groups))
        rows.append((role, name, predicted, selected))
    assert all(sum(r == role for r, *_ in rows) == 2 for role in ROLES)
    return rows


if __name__ == "__main__":
    import sys

    rows = evaluate(FRESH if "--fresh" in sys.argv else PROBES)
    print(
        "| Expected worker | Expected check | Lead selected | Correct worker selected |"
    )
    print("| --- | --- | --- | --- |")
    for row in rows:
        print("| " + " | ".join(v or "abstained" for v in row) + " |")
    print()
    print(
        "Correct role, correct skill given the role, and both correct out of 26 were",
        sum(r == p for r, n, p, s in rows),
        sum(n == s for r, n, p, s in rows),
        sum(r == p and n == s for r, n, p, s in rows),
        "respectively.",
    )
