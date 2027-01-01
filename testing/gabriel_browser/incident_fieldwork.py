"""Fresh two-record synthetic cases. Keep labels and role names out of inference."""
if __package__:
    from .incident_transfer import main
else:
    from incident_transfer import main
import sys

FIELDWORK = [
    (
        "recovery_learning",
        "gap",
        "The restoration console lists a completed restore of a scheduling database.",
        "The service acceptance record is missing. The recovery coordinator cannot determine whether users could open their calendars.",
    ),
    (
        "response_remediation",
        "benign",
        "A containment drill placed a dispatch handset in network isolation for eight minutes.",
        "The verified exercise authorization matches the handset serial number, operator and interval. The supervisor confirmed no additional changes.",
    ),
    (
        "identity_access",
        "attack",
        "A temporary librarian added a second authentication device to a trustee account.",
        "The trustee denied registering it. That device then approved a withdrawal to an unfamiliar bank.",
    ),
    (
        "dfir_evidence",
        "benign",
        "The forensic collection ledger shows a new custody seal on a preserved tablet.",
        "Two witnesses verified the authorized packaging replacement and the exact acquisition digest before and after the move.",
    ),
    (
        "incident_scoping",
        "attack",
        "A timeline ties a patient record export to three affected outpatient offices.",
        "The privacy officer confirmed that files from all three offices appeared on a public bulletin board without consent.",
    ),
    (
        "telemetry_health",
        "gap",
        "The central collector has a blank hour on its delivery chart.",
        "Heartbeat and clock readings are unavailable for that period. The archive did not retain sequence numbers.",
    ),
    (
        "malware_memory_exploit",
        "benign",
        "A memory image contains a sample flagged for modifying the graphics renderer.",
        "The approved accessibility overlay matches the exact binary digest and device enrollment. A signed installation receipt confirms its origin.",
    ),
    (
        "cloud_supply_chain",
        "attack",
        "A cloud workload began pulling a replacement image from an unrelated build registry.",
        "The publisher denied authorizing it. The replacement uploaded private invoices to an open file drop.",
    ),
    (
        "threat_intelligence",
        "benign",
        "An address on a reputation list appears in an approved route to a public university.",
        "The issuer verified that the listing referred to a previous tenant. Registration records match the university for the entire interval.",
    ),
    (
        "exposure_vulnerability",
        "gap",
        "A device inventory entry omits the installed component version.",
        "Patch status and reachability measurements are unavailable. The vendor bulletin alone cannot establish applicability.",
    ),
    (
        "detection_engineering",
        "benign",
        "A regression suite reports fewer rule matches after a field mapping revision.",
        "The approved test specification and independent replay verified that the change removes only duplicate positives.",
    ),
    (
        "alert_triage",
        "attack",
        "An analyst noticed a severity override hiding every alarm for a warehouse.",
        "The shift manager denied granting the exception. A visitor took restricted inventory while the alarms were suppressed.",
    ),
    (
        "threat_hunting",
        "attack",
        "A transcription process read unusual quantities of confidential meeting notes overnight.",
        "The process then sent copies to a personal mailbox. The records custodian disavowed that transfer.",
    ),
]

if __name__ == "__main__":
    main(sys.argv[1], FIELDWORK)
