"""One synthetic transfer case per specialty. Keep out of training."""
from collections import Counter
from random import Random
import sys
if __package__:
    from .incident_classroom import investigate
else:
    from incident_classroom import investigate

CASES = [
    (
        "telemetry_health",
        "gap",
        "The log ingestion clock drifted and the regional sensor heartbeat is intermittent.",
        "The last complete interval cannot be established from the surviving records.",
    ),
    (
        "recovery_learning",
        "attack",
        "During a restore test a backup inventory showed a new custodian.",
        "That custodian deleted every historical copy. The continuity lead denied authorizing any retention change.",
    ),
    (
        "exposure_vulnerability",
        "benign",
        "A branch appliance appears past its support lifecycle according to the version banner.",
        "The vendor verified an extended maintenance agreement and confirmed the installed patch covers this serial number.",
    ),
    (
        "identity_access",
        "attack",
        "A contractor added an authentication factor to a director's account.",
        "The director denied enrollment and a session using the new factor approved a payment to a new recipient.",
    ),
    (
        "threat_intelligence",
        "gap",
        "A community feed associates a domain with a defunct campaign.",
        "The entry omits its observation period and the current registration details are unavailable.",
    ),
    (
        "alert_triage",
        "benign",
        "A late notification batch elevated the severity of six dispatch alerts.",
        "The duty analyst confirmed six duplicates of one previously handled drill by matching the exercise identifiers.",
    ),
    (
        "dfir_evidence",
        "attack",
        "A preservation archive was reopened after the chain of custody was signed.",
        "A clerk replaced the original recording and altered the audit trail. Both signers denied authorizing the substitution.",
    ),
    (
        "malware_memory_exploit",
        "benign",
        "A volatile memory snapshot contains an unsigned binary loaded in the rendering process.",
        "An approved instrumentation manifest matches its exact bytes and the signed profiler launch record.",
    ),
    (
        "cloud_supply_chain",
        "attack",
        "A pipeline published a new library dependency to the internal build mirror.",
        "The maintainer disavowed the release. Independent records show the package copied confidential build output to a personal repository.",
    ),
    (
        "response_remediation",
        "benign",
        "The response coordinator requested network isolation of a laboratory printer.",
        "The exercise director verified that the exact device and time matched the authorized drill.",
    ),
    (
        "detection_engineering",
        "gap",
        "A correlation rule returned fewer matches on a regression fixture.",
        "The expected counts and reference event set were lost in migration.",
    ),
    (
        "incident_scoping",
        "attack",
        "An incident timeline links records from two affected clinics to one patient identifier.",
        "Both clinics verified unauthorized disclosure of the patient file to an unrelated third party.",
    ),
    (
        "threat_hunting",
        "attack",
        "An unusual process tree appeared on several endpoints after closing time.",
        "The new program moved private drawings to a public gallery. The design lead denied approving any publication.",
    ),
]


CHECK = [
    (
        "telemetry_health",
        "benign",
        "One sensor began delivering log records from a different source address.",
        "The documented relay change matches the new address, device signature and cutover minute.",
    ),
    (
        "alert_triage",
        "attack",
        "After a severity change, all fraud notifications bypassed the desk.",
        "The supervisor denied the exception. Four disputed transactions were hidden from the queue.",
    ),
    (
        "incident_scoping",
        "gap",
        "Investigators have a preliminary timeline for two potentially affected assets.",
        "Neither asset has a retained event history for the interval in question.",
    ),
    (
        "threat_intelligence",
        "benign",
        "A reputation provider listed an infrastructure address belonging to our courier.",
        "The provider confirmed a data entry error and issued a signed correction for this exact address.",
    ),
    (
        "threat_hunting",
        "benign",
        "Each evening an unusual process reads an entire catalog of photographs.",
        "The studio verified a scheduled thumbnail job with matching process identity, file list and timing.",
    ),
    (
        "dfir_evidence",
        "gap",
        "A custody transfer receipt references a forensic capture.",
        "The original acquisition signature and transfer timestamps are unavailable.",
    ),
    (
        "detection_engineering",
        "attack",
        "A production detection rule suddenly ignores one financial application.",
        "An unauthorized editor added the exception immediately before deleting payment records. The control owner denied permission.",
    ),
    (
        "exposure_vulnerability",
        "attack",
        "The patch management console reported a component version downgrade.",
        "A nonmember revoked the approved mitigation and published restricted records. The operator denied authorizing either action.",
    ),
    (
        "identity_access",
        "benign",
        "An account obtained an elevated role for a short session.",
        "The signed access request matches the approved principal, time window and permissions. Expiry occurred exactly as specified.",
    ),
    (
        "cloud_supply_chain",
        "benign",
        "A cloud deployment now reads configuration from a replacement storage bucket.",
        "The change board verified the exact bucket, workload and deployment time against the approved migration.",
    ),
    (
        "response_remediation",
        "attack",
        "A containment action disconnected a building from its emergency dispatch network.",
        "The incident commander denied issuing the order and verified that emergency calls were dropped.",
    ),
    (
        "recovery_learning",
        "benign",
        "A recovery exercise restored an old customer directory onto a separate machine.",
        "The authorized drill record matches the segregated machine and approved snapshot. Verification confirmed isolation.",
    ),
    (
        "malware_memory_exploit",
        "gap",
        "A sample description mentions a volatile memory artifact.",
        "The lab retained neither the sample nor any behavioral observations.",
    ),
]


FINAL = [
    (
        "identity_access",
        "attack",
        "A service identity opened a payroll session from a new device.",
        "The payroll team denies granting access. A verified bank account number was replaced during the session.",
    ),
    (
        "telemetry_health",
        "gap",
        "A data collector shows a forty minute ingestion delay.",
        "The status service retains only the most recent reading. Historical delivery receipts are missing.",
    ),
    (
        "response_remediation",
        "gap",
        "A rollback was proposed during the containment meeting.",
        "There is no decision record or execution receipt for the proposed change.",
    ),
    (
        "exposure_vulnerability",
        "benign",
        "A monthly scan lists a retired version of the package manager on a kiosk.",
        "The vendor confirmed the scanner used cached inventory. A signed inspection matches the patched release.",
    ),
    (
        "cloud_supply_chain",
        "attack",
        "A cloud storage policy was opened to anonymous visitors during a release.",
        "Visitors downloaded private contracts. The approved release excluded policy changes and the owner denied permission.",
    ),
    (
        "dfir_evidence",
        "benign",
        "Two forensic acquisitions have different filenames in the custody register.",
        "The signed register confirms an authorized relabeling. Both content digests match the original media.",
    ),
    (
        "threat_hunting",
        "attack",
        "An unusual desktop process repeatedly reads confidential drawings from a network folder.",
        "The process published the drawings on an unrestricted website. The rights holder disavowed publication.",
    ),
    (
        "incident_scoping",
        "benign",
        "A timeline links shipments from four affected warehouses to a common dispatch identifier.",
        "The signed dispatch ledger verified a single approved consignment covering those sites and quantities.",
    ),
    (
        "threat_intelligence",
        "gap",
        "A reputation report lists a recently transferred address range.",
        "The issuer cannot date the listing and has no record of which tenant held the range.",
    ),
    (
        "detection_engineering",
        "benign",
        "A detection rule stopped matching a regression sample after a parser change.",
        "The rule maintainer verified the approved change to exclude this synthetic record. All positive controls still matched.",
    ),
    (
        "malware_memory_exploit",
        "attack",
        "A binary found in volatile memory has the name of a trusted support tool.",
        "The supplier confirmed a counterfeit copy. The copy transmitted confidential files without permission.",
    ),
    (
        "recovery_learning",
        "attack",
        "The recovery team found that a backup retention window had shrunk to one day.",
        "The operator destroyed older copies beyond the approved procedure. The recovery manager denies requesting deletion.",
    ),
    (
        "alert_triage",
        "benign",
        "Several hundred identical alarms arrived in the notification queue at dawn.",
        "The approved pager rehearsal manifest matches every notification identifier, recipient and dispatch time.",
    ),
]


def main(model, cases):
    rows = cases.copy()
    Random(81724).shuffle(rows)
    counts = Counter()
    for i, (domain, label, a, b) in enumerate(rows):
        lead, peer, verdict, conflict = investigate(
            model, [("08:15", a), ("08:45", b)], []
        )
        print(i, domain, label, lead, peer, verdict, conflict, flush=True)
        counts[label, verdict] += 1
    print(list(counts.items()))


if __name__ == "__main__":
    cohorts = {"first": CASES, "check": CHECK, "final": FINAL}
    main(sys.argv[1], cohorts[sys.argv[2] if len(sys.argv) > 2 else "first"])
