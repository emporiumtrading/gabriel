"""Synthetic transfer with missing evidence on both risky and low-signal cases."""
from collections import Counter
import sys

if __package__:
    from .incident_classroom import investigate
else:
    from incident_classroom import investigate

# Missing data accompanies every decision and is never sufficient to assign a class.
CASES = [
    (
        "identity_access",
        "gap",
        "A staff login is recorded in a summary of authentication counts.",
        "The device and principal are unavailable. There is no individual event record.",
        "Individual session details",
    ),
    (
        "recovery_learning",
        "attack",
        "A restore rehearsal failed after the backup vault was emptied.",
        "An independent audit confirms the deletion of protected copies without permission. The custodian repudiated the order.",
        "Original workstation history",
    ),
    (
        "detection_engineering",
        "attack",
        "An editor changed the correlation rule to exclude all vault activity.",
        "The owner denied approval and a signed receipt confirms a restricted document was removed during the exclusion.",
        "Unrelated rule test history",
    ),
    (
        "threat_intelligence",
        "gap",
        "A reputation service mentions an address previously used by a hosting provider.",
        "The feed's publication date and current tenant are unknown. There is no connection history.",
        "Tenant history",
    ),
    (
        "response_remediation",
        "attack",
        "An isolation order interrupted traffic to the emergency booking service.",
        "The service owner denied requesting containment and confirmed that the interruption cancelled patient visits.",
        "Full recovery duration",
    ),
    (
        "incident_scoping",
        "attack",
        "A breach timeline puts a distribution mistake at two affected schools.",
        "Both principals confirmed confidential assessment records were delivered to unauthorized parties.",
        "Total number of recipients",
    ),
    (
        "exposure_vulnerability",
        "gap",
        "A patch report lists a discontinued product family.",
        "The inventory version is missing and the installed edition cannot be determined.",
        "Device inventory",
    ),
    (
        "alert_triage",
        "gap",
        "A weekly notification digest lists one alarm without a severity or category.",
        "The source ticket and explanation are unavailable.",
        "Original alert",
    ),
    (
        "cloud_supply_chain",
        "attack",
        "A new build pipeline sent private signing records to an external archive.",
        "The archive operator verified receipt. The release manager confirmed the transfer lacked authorization.",
        "Originating console history",
    ),
    (
        "telemetry_health",
        "gap",
        "Two sensor dashboards display different ingestion totals.",
        "Their clock intervals are missing. The data cannot establish whether either stream lost records.",
        "Collection boundaries",
    ),
    (
        "dfir_evidence",
        "attack",
        "A sealed forensic drive was checked out during a custody transfer.",
        "The named recipient denied taking possession and the vault officer verified a forged receipt and a missing drive.",
        "Lobby camera record",
    ),
    (
        "threat_hunting",
        "gap",
        "An endpoint shows a process launch count above its monthly median.",
        "The baseline period is incomplete and individual event records are missing.",
        "Daily comparison window",
    ),
    (
        "malware_memory_exploit",
        "attack",
        "A binary recovered from volatile memory impersonates a communications client.",
        "The developer disavowed the binary. Independent records confirm it disclosed private chats without consent.",
        "Original installation time",
    ),
]

if __name__ == "__main__":
    scores = Counter()
    for i, (role, label, a, b, gap) in enumerate(CASES):
        result = investigate(sys.argv[1], [("13:14", a), ("14:19", b)], [gap])
        print(i, role, label, *result, flush=True)
        scores[label, result[2]] += 1
    print(list(scores.items()))
