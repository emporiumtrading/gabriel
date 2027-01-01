"""Rotation 10. Synthetic first attempts, with outcome keys kept outside inference."""
import sys

if __package__:
    from .incident_transfer import main
else:
    from incident_transfer import main

CASES = [
    (
        "cloud_supply_chain",
        "attack",
        "The container registry recorded a new publisher for the payroll image.",
        "The build service denied publishing it. An independent audit confirmed the substitute image disclosed salary data to an unauthorized party.",
    ),
    (
        "telemetry_health",
        "benign",
        "A rail depot stopped forwarding audit events during the night shift.",
        "The signed maintenance schedule covers that exact collector and interval. Sequence checks after replay show complete delivery.",
    ),
    (
        "identity_access",
        "attack",
        "The registrar's authentication factor was replaced during an exam.",
        "The registrar repudiates the enrollment. A session using the replacement factor changed grades without permission.",
    ),
    (
        "response_remediation",
        "gap",
        "A containment request was marked complete for the studio laptop.",
        "The action receipt refers to a recycled device name. Neither serial number nor a current isolation check is available.",
    ),
    (
        "threat_hunting",
        "benign",
        "A rare process tree recurs each Friday on three pharmacy terminals.",
        "The approved inventory job manifest matches the binaries, parent process, terminals and exact launch times.",
    ),
    (
        "alert_triage",
        "gap",
        "A queue contains repeated high severity notifications with a common title.",
        "The source alert identifiers and grouping window were lost in transit. Whether these are duplicates is unresolved.",
    ),
    (
        "exposure_vulnerability",
        "benign",
        "A scanner flags an obsolete library version on a shipping kiosk.",
        "The vendor confirms a supported backport. The signed installed package and patch status match the fixed build exactly.",
    ),
    (
        "dfir_evidence",
        "attack",
        "A custody ledger shows a sealed disk image replaced during transfer.",
        "Two independent custodians verified deliberate unauthorized destruction of the original and falsification of its replacement receipt.",
    ),
    (
        "detection_engineering",
        "gap",
        "A correlation rule produces fewer matches after a schema migration.",
        "No labelled regression events or comparable baseline survived. The change in precision cannot be measured.",
    ),
    (
        "recovery_learning",
        "benign",
        "A rebuilt booking system skipped the normal first restore checkpoint.",
        "The approved recovery exercise specifies this exact skip. Independent recovery checks passed for every restored record.",
    ),
    (
        "incident_scoping",
        "attack",
        "The incident timeline now includes two additional warehouses beyond the initial affected site.",
        "Independent inventories confirmed unauthorized deletion of stock records at both sites by the same session.",
    ),
    (
        "malware_memory_exploit",
        "gap",
        "A volatile memory sample contains an unnamed executable region.",
        "The dump ends before the region contents. No provenance or behavioral evidence survived.",
    ),
    (
        "threat_intelligence",
        "gap",
        "Two external reports associate a shared hosting address with different campaigns.",
        "Both cite the same undated bulletin. Neither supplies a validity period or tenant identity.",
    ),
]

if __name__ == "__main__":
    main(sys.argv[1], CASES)
