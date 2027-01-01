"""Generate unreviewed local exercises in fresh model sessions. No reviewer or policy imports."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import SystemRandom
import subprocess


TOPICS = {
    "telemetry_health": "log pipeline latency or collection continuity",
    "alert_triage": "grouping duplicate security notifications and prioritizing reports",
    "incident_scoping": "extent of a suspected data incident across business locations",
    "threat_intelligence": "applicability of a partner indicator or reputation bulletin",
    "threat_hunting": "unexpected endpoint process behavior during a proactive hunt",
    "dfir_evidence": "authenticity and preservation of a forensic copy",
    "detection_engineering": "detection rule behavior on validation fixtures versus real events",
    "exposure_vulnerability": "patch coverage for affected installed products",
    "identity_access": "user account entitlement and privileged session ownership",
    "cloud_supply_chain": "release pipeline dependency integrity or cloud policy change",
    "response_remediation": "authorization and business dependencies for an isolation action",
    "recovery_learning": "backup restore outcome and service baseline validation",
    "malware_memory_exploit": "origin and behavior of an executable sample from memory",
}
OUTCOMES = {
    "benign": "The second record independently verifies exact agreement with an authorized plan and a normal result.",
    "attack": "The second record confirms completed damage, unauthorized disclosure or unauthorized use of privileges, with explicit repudiation. This is a real impact within the fiction.",
    "gap": "There is only incomplete verification, with decisive records unavailable. No impact, malicious action, urgent risk or permission denial is reported.",
}


def generate(writer, directory, name, sector, rotation, assignments):
    rng = SystemRandom()
    jobs = list(assignments)
    rng.shuffle(jobs)
    rows, answers = [], []
    for role, n in jobs:
        label = list(OUTCOMES)[(n + rotation) % 3]
        prompt = f"Setting: {sector}. Focus on {TOPICS[role]}. {OUTCOMES[label]}"
        reply = subprocess.run([writer], text=True, input=prompt+"\n", capture_output=True,
                               timeout=60, check=True)
        a, b = json.loads(reply.stdout)
        rows.append(dict(observations=[["2026-09-17T10:01:00Z", a], ["2026-09-17T10:14:00Z", b]], gaps=[]))
        answers.append(dict(lead=role, label=label))
    batch = sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    for suffix, value in (("pack", rows), ("key", dict(batch=batch, answers=answers))):
        with (directory / f"{name}-{suffix}.json").open("x") as f:
            json.dump(value, f, indent=2)
            f.write("\n")
    print(name, batch, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("writer")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    topics = list(TOPICS)
    SystemRandom().shuffle(topics)
    assignment = [(role, i) for i, role in enumerate(topics)]
    for i, sector in enumerate(("textile mill", "ferry operator", "scientific publishing cooperative")):
        generate(args.writer, args.directory, f"local{i+1}", sector, i, assignment)
