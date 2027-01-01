"""Rotation 11. New synthetic cases for the revised team."""
import sys

if __package__:
    from .incident_transfer import main
else:
    from incident_transfer import main

CASES = [
    (
        "alert_triage",
        "benign",
        "A surge of severe pager alerts reached the weekend duty roster.",
        "The approved paging exercise matched every alert ID, severity and delivery window. Independent operator receipts confirm the exercise.",
    ),
    (
        "identity_access",
        "gap",
        "A legacy account shows a new privilege label.",
        "The directory snapshot lacks a previous membership list or effective privilege record.",
    ),
    (
        "telemetry_health",
        "benign",
        "A weather station briefly ceased sending logs.",
        "A signed upgrade record matches that sensor and interval. The receiver verified all buffered messages arrived in sequence.",
    ),
    (
        "malware_memory_exploit",
        "attack",
        "A recovered memory image shows a counterfeit audio driver.",
        "Forensic replay verified that the driver disclosed private call recordings without consent.",
    ),
    (
        "incident_scoping",
        "attack",
        "The affected asset list grew from one lab to four laboratories.",
        "Operations confirmed unauthorized deletion of calibration records across all four locations during the same incident.",
    ),
    (
        "response_remediation",
        "benign",
        "The containment team disconnected two clinic printers.",
        "The signed response approval matches both serial numbers and exact times. A second operator verified the approved scope.",
    ),
    (
        "recovery_learning",
        "gap",
        "A restore exercise returned a success banner.",
        "The validation ledger lacks the restored record inventory and integrity results. Recovery completeness is unknown.",
    ),
    (
        "dfir_evidence",
        "gap",
        "Two archive copies of a forensic export have different sizes.",
        "The compression settings and original evidence hashes are unavailable. Neither copy has been authenticated.",
    ),
    (
        "cloud_supply_chain",
        "attack",
        "A cloud storage access policy changed during a service migration.",
        "The service owner denied permission. Audit records independently confirm unauthorized disclosure of patient records to an outside subscriber.",
    ),
    (
        "detection_engineering",
        "benign",
        "The updated rule silently excludes a new class of records.",
        "The approved rule specification matches this exclusion exactly. Independent positive and negative regression controls all passed.",
    ),
    (
        "threat_intelligence",
        "gap",
        "Three intelligence feeds repeat a reputation claim about a public resolver.",
        "Each cites one expired advisory. Its listed tenant has changed and applicability is unknown.",
    ),
    (
        "threat_hunting",
        "attack",
        "A previously unseen process sequence coincided with changes to library catalogues.",
        "The custodian confirmed the programs erased protected holdings without approval.",
    ),
    (
        "exposure_vulnerability",
        "benign",
        "A vulnerability scan flags a browser component on a museum terminal.",
        "The signed package digest matches the vendor security release. The vendor verified the fix in this installed build.",
    ),
]

if __name__ == "__main__":
    main(sys.argv[1], CASES)
