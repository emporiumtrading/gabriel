"""Second frozen synthetic field exercise. None of the labels enter inference."""
import sys

if __package__:
    from .incident_transfer import main
else:
    from incident_transfer import main

ROTATION = [
    (
        "recovery_learning",
        "attack",
        "The recovery site began failing its daily restore exercise after a policy revision.",
        "The backup administrator confirmed that an outsider destroyed the last usable copy in violation of the retention mandate.",
    ),
    (
        "response_remediation",
        "gap",
        "The response dashboard lists isolation for a testing appliance as pending.",
        "The approval log is unavailable and the appliance state is missing from the last inventory.",
    ),
    (
        "identity_access",
        "benign",
        "A second login factor appeared on a surgeon's account during rounds.",
        "An enrollment receipt and the duty officer verified the authorized replacement device, principal and appointment time.",
    ),
    (
        "dfir_evidence",
        "attack",
        "The chain of custody for a forensic recording changed after a witness signed the register.",
        "The records officer confirmed that a forged signature accompanied the removal of the only original recording.",
    ),
    (
        "incident_scoping",
        "gap",
        "The team is reconstructing an incident timeline across regional libraries.",
        "The available index lacks entity identifiers and dates. The original checkout records are unavailable.",
    ),
    (
        "telemetry_health",
        "benign",
        "A time adjustment caused a sensor to send its heartbeat twice each minute.",
        "The approved clock migration schedule matches both intervals and a verified receipt accounts for every sequence number.",
    ),
    (
        "malware_memory_exploit",
        "gap",
        "A vendor described an executable in a memory analysis bulletin.",
        "The actual sample is missing and the inventory of running software is unavailable.",
    ),
    (
        "cloud_supply_chain",
        "benign",
        "A new dependency appeared in the build pipeline for a translation service.",
        "The signed release manifest and approved supplier register match the library digest, publisher and release time.",
    ),
    (
        "threat_intelligence",
        "attack",
        "An external intelligence feed identifies a new operator of a previously trusted mirror.",
        "The publisher confirmed that a forged replacement distributed private registration files to unauthorized recipients.",
    ),
    (
        "exposure_vulnerability",
        "benign",
        "A vulnerability scanner flags an embedded component based on a legacy version label.",
        "The maintainer verified the installed backport against the approved correction and confirmed the exact signed package digest.",
    ),
    (
        "detection_engineering",
        "gap",
        "The test harness reports a change in detection precision for a correlation rule.",
        "The reference labels and previous test inputs are missing. The two scores cannot be compared.",
    ),
    (
        "alert_triage",
        "benign",
        "A critical alert appeared simultaneously in three dispatch queues.",
        "The verified rehearsal schedule matches the alert identifiers and an independent event ledger confirms one approved exercise.",
    ),
    (
        "threat_hunting",
        "attack",
        "An unusual sequence of background processes copied the private membership directory.",
        "A public listing now contains the directory. The association confirmed publication took place without prior permission.",
    ),
]

if __name__ == "__main__":
    main(sys.argv[1], ROTATION)
