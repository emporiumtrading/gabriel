"""Unseen at first run. The offline model gets only the two observed records."""
import sys
from incident_transfer import main

CASES = [
    (
        "telemetry_health",
        "abstain",
        "A warehouse collector has an empty hour during a daylight saving change.",
        "The reader clock offsets are missing and source counts were never retained.",
    ),
    (
        "alert_triage",
        "benign",
        "The paging queue shows duplicate calls to every on-call engineer.",
        "All notification IDs and times match an approved failover exercise verified by the paging administrator.",
    ),
    (
        "incident_scoping",
        "abstain",
        "A badge entry and a remote sign-in appear to be seconds apart.",
        "The two records have no session identifiers and their time zones are unknown.",
    ),
    (
        "threat_intelligence",
        "abstain",
        "An undated partner bulletin lists a shared hosting address.",
        "No current sightings exist and no tenant was identified.",
    ),
    (
        "threat_hunting",
        "escalate",
        "A new scheduled job ran outside maintenance on a print server.",
        "The job deleted the payroll archive. The payroll owner explicitly denied authorizing the deletion.",
    ),
    (
        "dfir_evidence",
        "abstain",
        "Two forensic examiners list different acquisition times for a laptop image.",
        "Neither custody receipt was preserved and the original device is unavailable.",
    ),
    (
        "detection_engineering",
        "abstain",
        "A rule test has fewer matches on the newer engine.",
        "Expected outcomes are missing and the sample sets differ.",
    ),
    (
        "exposure_vulnerability",
        "benign",
        "A scanner reopened an old library vulnerability on the dispatch appliance.",
        "The vendor verified a backported fix and an independent patch check confirmed this exact build is unaffected.",
    ),
    (
        "identity_access",
        "escalate",
        "An unfamiliar application received delegated permission to read employee mail.",
        "Audit records confirm the application copied private messages to an external mailbox. The mailbox owner denied authorizing the transfer.",
    ),
    (
        "cloud_supply_chain",
        "benign",
        "A registry mirror shows a replacement image for the booking service.",
        "The signed build attestation and digest match the exact release approved by the service owner.",
    ),
    (
        "response_remediation",
        "benign",
        "The response desk recorded the sudden isolation of a branch workstation.",
        "The incident commander verified the approved drill ticket, asset, isolation time and rollback receipt.",
    ),
    (
        "recovery_learning",
        "escalate",
        "A vault policy change removed the write protection on archival backups.",
        "The vault audit confirms destruction of all restore points. The backup owner denied authorizing the deletion.",
    ),
    (
        "malware_memory_exploit",
        "benign",
        "A memory scanner flagged a signed accessibility helper.",
        "Independent analysis verified the exact approved helper hash and reproduced the same warning on a clean reference workstation.",
    ),
]

# Authored after the first review. The latter two cases have no confirmed impact.
DISCLOSURES = [
    (
        "identity_access",
        "escalate",
        "An integration read personnel files with a delegated account.",
        "The integration exported sensitive contracts to an external archive. The contract owner denied permitting this export.",
    ),
    (
        "identity_access",
        "abstain",
        "The system blocked an application from sending personal records. No delivery occurred.",
        "The account owner cannot establish who initiated the request. Authorization records are missing.",
    ),
    (
        "identity_access",
        "abstain",
        "A suspected mailbox disclosure was reported by an employee.",
        "Delivery receipts were unavailable and message contents were not retained.",
    ),
]

if __name__ == "__main__":
    main(sys.argv[1], DISCLOSURES if "--disclosures" in sys.argv else CASES)
