"""Offline coaching based on closed exercises. Never provide answers or holdout examples."""

LESSONS = {
    "telemetry_health": "Reconcile counts per source and interval. A second collector's complete batch cannot explain missing records.",
    "alert_triage": "Identify a retained original and compare urgency and timing before treating grouped alerts as duplicates.",
    "incident_scoping": "A verified loss on one resource requires escalation even when another is intact. Report the narrower boundary.",
    "threat_intelligence": "Compare the exact published indicator at contact time. A retired listing plus verified reassignment can explain ordinary use. Distinct domains and former tenants do not transfer reputation. Escalate independent current harm.",
    "threat_hunting": "Compare observed inputs, owner and output destination with the approved task. An unfamiliar job name alone is inconclusive.",
    "dfir_evidence": "Validate custody separately from benign transformations. Compare both version digests and the signed change history.",
    "detection_engineering": "Check that the replay covered the full expected trigger interval. Short observation windows leave efficacy unknown.",
    "exposure_vulnerability": "Use verified installed revision and vendor applicability, including backports. An unchanged display version alone cannot resolve a missing hotfix result.",
    "identity_access": "Compare subject, resource, authority and effective interval. A grant expiring on time needs evidence of session termination.",
    "cloud_supply_chain": "Compare artifact identity, signer and actual deployed inputs. Separate current deployment from approved exceptions on other tiers.",
    "response_remediation": "Test the order of failover and isolation and who remained affected. Distinguish an approved drill from extra disruption.",
    "recovery_learning": "Verify restored integrity and witnessed functional checks after restart. Cite the independent validation when it settles readiness.",
    "malware_memory_exploit": "Compare active behavior with an independently verified baseline. Separate unauthorized modification from an expected signed runtime change."
}
