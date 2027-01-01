"""Evaluate the local model on isolated new evidence with unrelated background."""
import json
from random import SystemRandom
import sys
from pathlib import Path
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tooling.scripts.gabriel_device_review import TEAM, handoff

CASES = {
    "threat_hunting": "activity category process",
    "alert_triage": "alert state open",
    "telemetry_health": "coverage state stale",
    "incident_scoping": "activity category file",
    "identity_access": "identity authorized no",
    "dfir_evidence": "artifact custody gap",
    "detection_engineering": "detection differs from expectation",
    "exposure_vulnerability": "exposure reachable yes",
    "threat_intelligence": "indicator matched",
    "cloud_supply_chain": "cloud authorized unknown",
    "response_remediation": "response_check passed no",
    "recovery_learning": "recovery result fail",
    "malware_memory_exploit": "forensic_artifact integrity mismatch",
}


TRANSFER = {
    "threat_hunting": "activity category network",
    "alert_triage": "alert state resolved",
    "telemetry_health": "coverage state missing",
    "incident_scoping": "activity category authentication",
    "identity_access": "identity authorized yes",
    "dfir_evidence": "artifact custody complete",
    "detection_engineering": "detection matches expectation",
    "exposure_vulnerability": "exposure reachable no",
    "threat_intelligence": "indicator did not match",
    "cloud_supply_chain": "cloud authorized no",
    "response_remediation": "response_check passed yes",
    "recovery_learning": "recovery result pass",
    "malware_memory_exploit": "forensic_artifact integrity match",
}


def run(model):
    random = SystemRandom()
    trials = []
    cases = TRANSFER if "--transfer" in sys.argv else CASES
    assert set(cases) == set(TEAM)
    for role, signal in cases.items():
        previous = random.choice(sorted(set(CASES.values()) - {signal}))
        packet = dict(
            reviewer=random.choice(TEAM), current=[signal], previous=[previous]
        )
        try:
            selected = TEAM[handoff(model, packet)]
        except (ValueError, subprocess.SubprocessError):
            selected = None
        trials.append(dict(input=packet, expected=role, selected=selected))
    print(json.dumps(trials))


if __name__ == "__main__":
    run(sys.argv[1])
