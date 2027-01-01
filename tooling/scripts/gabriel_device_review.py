"""Serve only the Workbench's fixed specialist packets on the local Mac."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from gabriel.identity.device_review import (
    valid,
    options,
    publish,
    read,
    valid_challenge,
    CHALLENGES,
    REVIEWERS,
)
from gabriel.identity.team_instruction import LESSONS
from gabriel.identity.supervisor_review import LESSON
from gabriel.identity.legitimate_activity import LESSONS as ACTIVITY_REVIEW
from gabriel.identity.evidence_checks import CHECKS
from gabriel.identity.permission_review import REVIEW as PERMISSION_REVIEW
from gabriel.identity.ownership import LESSONS as OWNERSHIP
from gabriel.identity.browser_timing import validate_forensic
from gabriel.identity.device_handoffs import TEAM, valid_handoff
from gabriel.identity.role_lessons import CHARTERS
from gabriel.identity.device_inquiries import PATH_MATCH, path_answer, valid_packet, valid_answer


NORMAL_REVIEW = {
    role: " ".join(filter(None, (ACTIVITY_REVIEW.get(role), CHECKS.get(role), OWNERSHIP.get(role))))
    for role in ACTIVITY_REVIEW.keys() | CHECKS.keys() | OWNERSHIP.keys()
}

for role in ("identity_access", "incident_scoping", "alert_triage", "response_remediation"):
    NORMAL_REVIEW[role] = (NORMAL_REVIEW.get(role, "") + " " + PERMISSION_REVIEW).strip()


def advise(model, packet):
    if not valid(packet):
        raise ValueError
    role = packet["role"]
    prompt = dict(
        task="Select the next defensive question for "
        + role
        + ". "
        + LESSONS[role][1] + " " + NORMAL_REVIEW.get(role,"")
        + " Select the specific follow-up best suited to the completed checks. A shared visibility gap may affect other sources. Prioritize resolving any conflict. Do not infer compromise.",
        observations=[
            dict(index=0, content="Checks completed: " + ", ".join(packet["checks"])),
            dict(
                index=1,
                content="Review priority: "
                + packet["priority"]
                + ". Review context: "
                + packet["basis"]
                + ". Peer conflict: "
                + str(packet["conflict"]),
            ),
        ],
        options=[dict(index=i, answer=s) for i, s in enumerate(options(role))],
    )
    return decide(model, prompt, role=role)


def challenge(model, packet):
    if not valid_challenge(packet):
        raise ValueError
    role, index = packet["sender"], packet["question"]
    recipient = REVIEWERS[role][index]
    prompt = dict(
        mode="evidence_challenge",
        task=f"Review the returned observation for {role.replace('_', ' ')}. "
        "Choose the most directly relevant uncertainty to investigate. The initial request is background. "
        "Assess the observed data, not the name or specialty of the worker. "
        "Cite the returned observation.",
        observations=[
            dict(index=0, content="Your question: " + options(role)[index]),
            dict(
                index=1,
                content=recipient.replace("_", " ")
                + " reported "
                + ", ".join(packet["signals"])
                + ". Checks: "
                + ", ".join(packet["checks"]),
            ),
        ],
        options=[dict(index=i, answer=s) for i, (_, s) in enumerate(CHALLENGES)],
    )
    if not hasattr(model, "select"):
        return decide(model, prompt, require_return=True, role=role)
    # The second specialist never sees the first vote. Both see the same
    # return, so agreement must not be interpreted as another source.
    peer = recipient if recipient != role else next(
        owner for owner, _ in CHALLENGES if owner != role
    )
    def ask(owner, instruction):
        task = prompt["task"] + " " + LESSON + " " + instruction + " " + NORMAL_REVIEW.get(owner,"")
        reviewed = dict(prompt, task=task)
        return decide(model, reviewed, require_return=True, role=owner)

    first = ask(role, LESSONS[role][1])
    second = ask(peer, LESSONS[peer][1])
    choice = first
    if first != second:
        choice = ask("supervisor", (
            f"The specialists proposed options {first} and {second}. Select one of those "
            "two checks using the returned observation. Choose the test that can distinguish "
            "the explanations. This is a follow-up question only."))
        if choice not in (first,second):
            raise ValueError("Unbound challenge")
    return dict(first=first, second=second, choice=choice, peer=peer)


RESPONSIBILITIES = {
    "alert_triage": "alertTriage",
    "cloud_supply_chain": "cloudSupplyChain",
    "detection_engineering": "detectionEngineering",
    "dfir_evidence": "evidenceCustody",
    "exposure_vulnerability": "exposureVulnerability",
    "identity_access": "identityAccess",
    "incident_scoping": "incidentTimeline",
    "malware_memory_exploit": "malwareMemory",
    "recovery_learning": "recoveryVerification",
    "response_remediation": "responseRemediation",
    "telemetry_health": "telemetryHealth",
    "threat_hunting": "threatHunting",
    "threat_intelligence": "threatIntelligence",
}


def handoff(model, packet):
    if not valid_handoff(packet):
        raise ValueError
    # Distinguish source availability from rule coverage and event ordering
    # from anomalous behaviour. The initial worker is not the answer key.
    domains = {
        "coverage": "sensor log delivery",
        "indicator": "external intelligence indicator",
        "cloud": "cloud platform configuration",
        "detection": "detection rule test",
        "alert": "alert queue",
        "activity": "event timeline",
        "identity": "account privilege",
        "artifact": "evidence provenance",
        "forensic_artifact": "memory sample",
        "response_check": "response dependency check",
        "exposure": "vulnerability exposure",
    }

    def describe(value):
        kind, _, rest = value.partition(" ")
        if value in ("activity category process", "activity category network"):
            return "behavioural observation " + rest
        return domains.get(kind, kind) + " " + rest

    prompt = dict(
        mode="new_evidence_owner",
        task="Delegate the newly observed evidence in record 1 to the specialist responsible for its review. Cite record 1. Record 0 is background only.",
        observations=[
            dict(index=0, content="Earlier context: " + ", ".join(packet["previous"])),
            dict(
                index=1,
                content="New observation: "
                + ", ".join(map(describe, packet["current"])),
            ),
        ],
        options=[
            dict(index=i, role=RESPONSIBILITIES[role], answer=CHARTERS[role])
            for i, role in enumerate(TEAM)
        ],
    )
    return decide(model, prompt, require_return=True)


def inquiry(model, packet):
    if not valid_packet(packet):
        raise ValueError
    result = subprocess.run(
        [getattr(model,"model",model)],
        input=json.dumps(dict(mode="inquiry", options=[], **packet)) + "\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    answer = json.loads(result.stdout)
    if packet["observations"][0] == PATH_MATCH:
        if not valid_answer(path_answer(packet["observations"], answer)):
            raise ValueError("Unsupported path comparison")
        return answer
    if type(answer) is not dict or set(answer) != {
        "owner",
        "routine",
        "concern",
        "question",
    }:
        raise ValueError
    owner = answer.pop("owner")
    answer["recipient"] = next(
        (r for r, value in RESPONSIBILITIES.items() if value == owner), None
    )
    if not valid_answer(answer):
        raise ValueError
    return answer


def decide(model, prompt, require_return=False, *, role="supervisor"):
    if hasattr(model,"select"):
        index,ref=model.select(role,prompt,lambda packet: generate(model.model,packet))
    else:
        index,ref=generate(model,prompt)
    if require_return and ref != 1:
        raise ValueError
    return index


def generate(model, prompt):
    result = subprocess.run(
        [model],
        input=json.dumps(prompt) + "\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    index, ref = map(int, result.stdout.split())
    if index not in range(len(prompt["options"])) or ref not in (0, 1):
        raise ValueError
    return index,ref


def forensic(model, packet):
    earlier, later = validate_forensic(packet)["events"]
    # Keep the model's display order fixed, independent of the source clocks.
    # Never pass labels, raw timestamps, categories or the initial prediction.
    times = {earlier: "earlier", later: "later"}
    answers = [
        "A is earlier, test A before B",
        "B is earlier, test B before A",
        "Verify clocks if timing conflicts",
        "Seek linkage if session labels differ",
    ]
    prompt = dict(
        task="Digital forensics. The records are listed alphabetically. Choose the test that starts with the EARLIER event. Read the timestamp labels before choosing. Gap in seconds: "
        + packet["band"]
        + ". Shared device, session and "
        + packet["binding"]
        + ".",
        observations=[
            dict(index=i, content=f"Event {key} timestamp: {times[key]}")
            for i, key in enumerate("AB")
        ],
        options=[dict(index=i, answer=answer) for i, answer in enumerate(answers)],
    )
    return decide(model, prompt, role='dfir_evidence')


def serve(root, model, stop=None):
    if (
        root.is_symlink()
        or not root.is_dir()
        or root.stat().st_uid != os.getuid()
        or root.stat().st_mode & 0o077
    ):
        raise ValueError("Use an owner-only queue directory")
    while not (stop and stop.is_set()):
        for path in (
            sorted(root.glob("*.forensic"))
            + sorted(root.glob("*.inquiry"))
            + sorted(root.glob("*.specialist"))
            + sorted(root.glob("*.challenge"))
            + sorted(root.glob("*.handoff"))
        ):
            if stop and stop.is_set():
                return
            if not re.fullmatch(
                r"[a-f0-9]{32}\.(?:specialist|challenge|handoff|inquiry|forensic)",
                path.name,
            ):
                continue
            reply = path.with_suffix(".advice")
            if reply.exists():
                continue
            try:
                review = {
                    ".forensic": forensic,
                    ".inquiry": inquiry,
                    ".challenge": challenge,
                    ".specialist": advise,
                    ".handoff": handoff,
                }[path.suffix]
                packet = read(path)
                choice = review(model, packet)
                if stop and stop.is_set():
                    return
                if read(path) != packet:
                    continue
            except (OSError, ValueError, subprocess.SubprocessError, RuntimeError, EOFError):
                choice = None
            if path.exists() and not (stop and stop.is_set()):
                publish(reply, choice)
                if not path.exists():
                    reply.unlink(missing_ok=True)
        time.sleep(0.2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("reviewer", type=Path)
    args = parser.parse_args()
    serve(args.directory, args.reviewer.resolve(strict=True))
