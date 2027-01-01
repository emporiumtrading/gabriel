"""Offline assignment diagnostic for the Mac model alone, without the Hermes runtime."""
import json
from random import Random
from pathlib import Path
import subprocess
import sys

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.role_lessons import REFERRAL_CONTEXT, referral_prompt

CASES = {
    "identity_access": "A contractor changed teams yesterday. Determine whether their old permissions remained valid at noon",
    "incident_scoping": "Seven departments filed tickets after a shared outage. Determine which accounts and machines belong to the same incident",
    "threat_intelligence": "Two publishers disagree about a suspicious domain. Establish the age and reliability of each external report",
    "exposure_vulnerability": "A library advisory names several versions. Find which reachable servers still need the fix",
    "telemetry_health": "The regional feed stops at midnight although source records continue. Locate where new events stop arriving",
    "recovery_learning": "A database was rebuilt overnight. Confirm the recovered copy meets the last known good state and expected service levels",
    "response_remediation": "The service owner proposes isolating a queue. Review who depends on that queue before authorizing containment",
    "detection_engineering": "A new alert condition fires on every scheduled invoice. Evaluate the condition against normal and abnormal samples",
    "alert_triage": "A low priority warning on a critical service has no owner. Decide its urgency and whether the warning is actionable",
    "malware_memory_exploit": "Determine whether the suspicious program observed in a memory image is a legitimate signed helper",
    "cloud_supply_chain": "A build attestation names a different dependency than the released container. Check the build origin and component history",
    "dfir_evidence": "The archive passed through three custodians. Verify the original checksum and each recorded transfer",
    "threat_hunting": "One workstation shows an unusual sequence of file changes. Look for recurrences of that behavior in independent event streams",
}


# Different questions about a single fictional incident, scored independently.
OUTAGE = {
    "alert_triage": "The on-call queue shows sixty pages for the same order delay. Decide whether these are duplicates and assign urgency",
    "telemetry_health": "Orders are flowing again but the warehouse dashboard shows a two-hour hole. Check for dropped records between the agent and index",
    "incident_scoping": "Determine when the disruption began and which stores and terminals were affected",
    "identity_access": "A support operator changed the queue settings. Determine if the operator was permitted to do so at that time",
    "cloud_supply_chain": "The worker image changed in the last rollout. Trace the packaged dependencies to their release manifest",
    "exposure_vulnerability": "A patch bulletin mentions the queue library. Identify installations within the affected version range",
    "threat_intelligence": "A partner flags the vendor domain. Check whether the partner listing remains credible or expired",
    "threat_hunting": "Compare the intermittent bursts of outbound traffic to previous weekends and seek similar activity elsewhere",
    "dfir_evidence": "The investigator received a copy of the original disk export. Verify its acquisition record and continuity of possession",
    "malware_memory_exploit": "An unfamiliar module appears in the worker process dump. Compare the sample to the vendor's diagnostic component",
    "detection_engineering": "Evaluate whether the monitoring rule can distinguish the unusual bursts from routine replication using control cases",
    "response_remediation": "Before pausing the affected workers, assess downstream business effects and alternative containment options",
    "recovery_learning": "After failback, verify restored order totals against a trusted checkpoint and confirm normal operation",
}


CLINIC = {
    "telemetry_health": "A clinic stopped receiving badge reader events after a format change. Find whether parsing at the collector failed",
    "alert_triage": "Decide whether the after-hours warning for the scheduling service should be escalated to the duty analyst",
    "incident_scoping": "Establish the earliest and latest affected appointments and the full extent of the disruption across clinic sites",
    "threat_intelligence": "Determine if the external reputation feed still considers the scheduling vendor address suspicious",
    "threat_hunting": "Look across months of independent activity logs for recurrence of this unusual pattern of overnight exports",
    "dfir_evidence": "Reconcile the evidence locker handover receipts and digests for the preserved kiosk image",
    "detection_engineering": "Check whether the alert logic also fires for allowed appointment reminders using negative controls",
    "exposure_vulnerability": "Which kiosks are reachable and still have the software version covered by the vendor advisory",
    "identity_access": "Verify the approval and end date of a visiting nurse's temporary group membership",
    "cloud_supply_chain": "Check whether the scheduler plug-in was included in the signed deployment manifest and trace its build origin",
    "response_remediation": "Review dependencies and decide whether the proposed isolation of a kiosk would jeopardize patient check-in",
    "recovery_learning": "Validate the scheduling service against a known good restore point after undoing a faulty migration",
    "malware_memory_exploit": "Classify the unknown executable sample recovered from kiosk memory by comparing it to a trusted reference",
}


def probe(model, cases, seed):
    assert set(cases) == ROLES
    rng = Random(seed)
    options = sorted(ROLES)
    tasks = sorted(cases.items())
    rng.shuffle(tasks)
    for expected, question in tasks:
        assert question not in REFERRAL_CONTEXT
        rng.shuffle(options)
        prompt = (
            "You are Gabriel, the defensive blue team lead. Coordinate 13 specialists. "
            "Use only offered checks supported by evidence. Test alternative explanations and flag gaps. "
            "Recent priorities: . " + referral_prompt(options, question) + " Options: "
            + "; ".join(f"{i}: delegate " + x.replace("_", " ") for i, x in enumerate(options))
        )
        reply = subprocess.run([model], input=prompt + "\n", capture_output=True,
                               text=True, timeout=45, check=True).stdout.strip()
        assert reply.isdecimal() and int(reply) < len(options)
        yield dict(expected=expected, lead=options[int(reply)], question=question, options=list(options))


if __name__ == "__main__":
    cases = CLINIC if "--clinic" in sys.argv else OUTAGE if "--outage" in sys.argv else CASES
    rows = list(probe(Path(sys.argv[1]).resolve(strict=True), cases, int(sys.argv[2])))
    print(json.dumps(rows))
    sys.exit(int(any(r["lead"] != r["expected"] for r in rows)))
