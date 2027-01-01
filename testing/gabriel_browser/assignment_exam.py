"""Standalone local model exam. Synthetic observations never enter a live case."""
import json
from secrets import SystemRandom

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.role_lessons import referral_prompt, REFERRAL_CONTEXT

EXERCISES = {
    "telemetry_health": "The dashboard is green but the collector missed twenty minutes of heartbeats. Establish whether the log stream caught up",
    "alert_triage": "Two paging channels opened tickets with one alarm number. Decide how many notifications need escalation",
    "incident_scoping": "Find the first and last verified sightings and list the affected business systems",
    "threat_intelligence": "An outside partner flagged a domain last winter. Check whether its reputation report is still current",
    "threat_hunting": "A nightly task ran during lunch. Compare the unusual run with its usual pattern across endpoints",
    "dfir_evidence": "An export changed hands twice. Verify collection receipts and hashes for both transfers",
    "detection_engineering": "A clean fixture fired the rule while the positive example was missed. Measure the regression",
    "exposure_vulnerability": "Which deployed software revisions are included in the vendor patch advisory",
    "identity_access": "A former contractor still appears in a privileged group. Verify when their entitlement should have ended",
    "cloud_supply_chain": "A published image differs from the components listed in the signed release manifest. Verify its build origin",
    "response_remediation": "Before recommending isolation, identify the production services that depend on the proposed target",
    "recovery_learning": "A database was rebuilt overnight. Compare it with the last trusted restore point before reopening",
    "malware_memory_exploit": "An unfamiliar executable appeared in a memory snapshot. Compare the sample with a known benign reference",
}


TRANSFER = {
    "telemetry_health": "The west site switched log forwarders on Tuesday. Check whether every branch still sends records",
    "alert_triage": "The on-call inbox shows thirty copies of the same warning. Establish the number of unique alarms",
    "incident_scoping": "Only two laptops are confirmed so far. Enumerate every affected workstation and the time span of impact",
    "threat_intelligence": "The watchlist supplier retired a network address last month. Establish whether that indicator remains valid",
    "threat_hunting": "A signing utility appeared outside office hours. Test whether comparable behavior is routine on similar hosts",
    "dfir_evidence": "A disk image moved between teams. Account for the custodians and verify the digest at receipt",
    "detection_engineering": "A revised correlation condition missed the seeded event. Retest against both benign and malicious examples",
    "exposure_vulnerability": "The vendor lists a fixed package revision. Count devices still running an affected version",
    "identity_access": "A temporary entitlement may have survived an employee transfer. Check the group grant and its end date",
    "cloud_supply_chain": "The release pipeline lists a package absent from the deployment manifest. Reconcile the component inventory",
    "response_remediation": "A proposed quarantine could disrupt payroll. Determine the service dependencies before the change",
    "recovery_learning": "A backup was just restored. Verify that its contents match the approved baseline",
    "malware_memory_exploit": "An unknown binary was collected from volatile memory. Assess whether it resembles an approved diagnostic sample",
}


def evaluate(agent, transfer=False):
    exercises = TRANSFER if transfer else EXERCISES
    assert set(exercises) == ROLES
    options = sorted(ROLES)
    tasks = list(exercises.items())
    rng = SystemRandom()
    rng.shuffle(tasks)
    results = []
    for expected, text in tasks:
        assert text not in REFERRAL_CONTEXT
        rng.shuffle(options)
        index = agent.choose(["delegate " + r for r in options],
                             referral_prompt(options, text), lambda: None)
        results.append(dict(question=text, expected=expected, lead=options[index],
                            options=list(options)))
    print(json.dumps(dict(decisions=results)))
    assert all(r["lead"] == r["expected"] for r in results)
