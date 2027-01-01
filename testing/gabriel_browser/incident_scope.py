"""Fresh near-boundary exercise for approval scope. Synthetic records only."""
from __future__ import annotations
import sys

if __package__:
    from .incident_transfer import main
else:
    from incident_transfer import main

CASES = [
    (
        "malware_memory_exploit",
        "benign",
        "A security sample in volatile memory resembles a capture utility.",
        "Binary identity and launch interval match the approved usability study, with no other actions.",
    ),
    (
        "identity_access",
        "attack",
        "A museum registrar received approved read access to the exhibits account.",
        "The registrar subsequently granted an outsider an administrator role beyond the approved scope. The outsider altered ownership records.",
    ),
    (
        "recovery_learning",
        "benign",
        "An archived payroll database was restored to an isolated verification appliance.",
        "The audit ledger and approval receipt match the exact restoration and subsequent disposal.",
    ),
    (
        "incident_scoping",
        "attack",
        "A timeline review covers two affected volunteer centers in a permitted survey.",
        "Files from a third center were posted to a public forum without consent. The approved survey excluded those members.",
    ),
    (
        "telemetry_health",
        "benign",
        "A collector was moved to another ingestion endpoint for a scheduled cutover.",
        "Event sequence and source fingerprints match the approved migration; no other changes.",
    ),
    (
        "response_remediation",
        "attack",
        "The response lead authorized temporary isolation of one office kiosk.",
        "An operator disconnected all production terminals outside the approved scope. The hospital confirmed the loss of booking service.",
    ),
    (
        "cloud_supply_chain",
        "attack",
        "A cloud release included an approved change to storage retention.",
        "The same deployment also granted anonymous access without authorization. Transaction records confirm downloads of private archives.",
    ),
    (
        "exposure_vulnerability",
        "benign",
        "Support staff temporarily restored an earlier component version.",
        "The signed exception and compensating control match the authorized maintenance window; no additional accounts.",
    ),
    (
        "alert_triage",
        "attack",
        "A severity exception was approved for alarms on a decommissioned door.",
        "The exception was extended to an operating vault without permission and hid a confirmed theft.",
    ),
    (
        "dfir_evidence",
        "benign",
        "A custody transfer changed the seal number on an evidence container.",
        "The original receipt, seal register and signed approval match the handover at both ends.",
    ),
    (
        "threat_intelligence",
        "attack",
        "A trusted publisher issued an approved update to its indicator feed.",
        "The publisher later confirmed a forged addendum redirected subscribers to a replica that disclosed personal records.",
    ),
    (
        "detection_engineering",
        "benign",
        "A rule regression fixture includes simulated privilege activity.",
        "The expected outcomes and execution receipt match the approved test plan; no unauthorized changes were observed.",
    ),
    (
        "threat_hunting",
        "benign",
        "A background process collected images from unattended exhibition workstations.",
        "The process signature, timing and destination match the approved gallery backup; no additional actions.",
    ),
]

if __name__ == "__main__":
    main(sys.argv[1], CASES)
