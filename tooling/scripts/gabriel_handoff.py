"""Independent, on-device requests after a returned comparison."""
import json
import subprocess

from gabriel.identity.hunt_reasoning import FOCUS
from gabriel.identity.team_instruction import LESSONS

CHECKS = {
    "identity_access": "look for earlier activity under an account label",
    "incident_scoping": "compare later activity under an account label",
    "alert_triage": "check activity after a flagged program",
    "threat_hunting": "check file and DNS groups before public traffic",
    "malware_memory_exploit": "check network activity after resource use",
    "threat_intelligence": "test recurring destination counts",
    "dfir_evidence": "compare outbound counters during a public connection",
}
PREFIX = "follow_open_"


def consult(model, packet, receipts, check, progress, *, history=()):
    """Never pass source strings, earlier votes or free-form answers between models."""
    event = packet["feedback"]
    size = len(receipts)
    if (
        not size
        or type(event) is not dict
        or set(event) != {"owner", "reviewers", "matches", "size"}
        or type(event["size"]) is not int
        or event["size"] != size
        or event["owner"] not in CHECKS
        or receipts[-1]["stage"] != PREFIX + event["owner"]
        or type(event["matches"]) is not int
        or not 0 <= event["matches"] <= len(receipts[-1]["rows"])
        or type(event["reviewers"]) is not list
        or event["reviewers"][:1] != [event["owner"]]
        or any(r not in FOCUS for r in event["reviewers"])
        or len(set(event["reviewers"])) != len(event["reviewers"])
    ):
        raise ValueError("Invalid specialist result")
    returning = packet.get("returning", [])
    if type(returning) is not list or any(role not in FOCUS for role in returning):
        raise ValueError("Invalid returning specialist")
    stages = packet["supervision"]
    options = ["no specific request"]
    roles = []
    for stage in stages:
        role = stage.removeprefix(PREFIX)
        counts = packet["comparisons"][stage]
        if (
            role not in CHECKS
            or stage != PREFIX + role
            or role in roles
            or type(counts) is not list
            or len(counts) != 4
            or any(type(n) is not int or not 0 <= n <= 50000 for n in counts)
        ):
            raise ValueError("Invalid offered check")
        roles.append(role)
        options.append(
            f"{CHECKS[role]} ({counts[0]} nearby tables, {counts[1]} prior windows, "
            f"{counts[2]} prior checks by this role yielding {counts[3]} new matches)"
        )
    waiting = (
        packet.get("waiting")
        if packet.get("sources")
        else deferred(history, receipts, roles)
    )
    for i, role in enumerate(roles, 1):
        if packet.get("sources") and role in (waiting or []):
            options[i] += " (earlier request still pending for this exact observation)"
        elif not packet.get("sources") and role in waiting:
            options[
                i
            ] += " (previously requested role, no subsequent check by this role)"
    requests = {}
    for role in dict.fromkeys([*event["reviewers"], *returning]):
        check()
        progress(role)
        reminder = (
            "This is the result of your earlier request. " if role in returning else ""
        )
        prompt = (
            reminder
            + f"You are the {role.replace('_', ' ')} specialist. {LESSONS[role][1]} "
            f"{FOCUS[role]} The last task was to {CHECKS[event['owner']]}. "
            f"It returned {event['matches']} new matches. A match is tentative. "
            "An empty sample cannot rule out activity. Request a check to test "
            "an alternative or address a gap. Do not assume the options concern "
            "the same subject. Choose 0 if none is relevant. "
            + "; ".join(f"{i}: {option}" for i, option in enumerate(options))
        )
        try:
            answer = subprocess.run(
                [model],
                input=prompt + "\n",
                text=True,
                capture_output=True,
                timeout=45,
                check=True,
            )
            index = json.loads(answer.stdout)
            if type(index) is not int or not 0 <= index <= len(roles):
                raise ValueError("Invalid request")
            requests[role] = roles[index - 1] if index else None
        except (ValueError, subprocess.SubprocessError, OSError):
            requests[role] = "unavailable"
        check()
    return dict(
        size=size,
        owner=event["owner"],
        matches=event["matches"],
        offered=roles,
        requests=requests,
    )


def brief(turn):
    """Summarize requests as suggestions, never as extra observations."""
    votes = ", ".join(
        f"{role} requests {target}"
        for role, target in turn["requests"].items()
        if target in CHECKS
    )
    return (
        f" Last {turn['owner']} check returned {turn['matches']} new matches. "
        + (votes or "No specific request")
        + ". These are suggestions on the same sample. Decide independently. "
    ).replace("_", " ")


def verified(report, turns):
    """Bind each recorded handoff to a completed check and its actual successor."""
    receipts = report["receipts"]
    results = {
        c["evidence"][-1]: c
        for c in report["challenges"]
        if c["name"]
        in {
            "compare_context_labels",
            "verify_recurring_destination",
            "compare_outbound_counters",
        }
    }
    cited = {e["ref"]: e["reviewers"] for e in report["focus_history"]}
    from gabriel.identity.hunt_followup import requesters

    previous = 0
    for index, turn in enumerate(turns):
        if type(turn) is not dict or set(turn) != {
            "size",
            "owner",
            "matches",
            "offered",
            "requests",
            "selected",
        }:
            raise ValueError("Invalid handoff")
        size = turn["size"]
        if type(size) is not int or not previous < size < len(receipts):
            raise ValueError("Invalid handoff checkpoint")
        previous = size
        ref = receipts[size - 1]["ref"]
        result = results.get(ref)
        owner = turn["owner"]
        offered = turn["offered"]
        if (
            not result
            or owner not in CHECKS
            or result["role"] != owner
            or receipts[size - 1]["stage"] != PREFIX + owner
            or type(turn["matches"]) is not int
            or turn["matches"] != result["metrics"]["new_matches"]
            or type(offered) is not list
            or any(r not in CHECKS for r in offered)
            or len(set(offered)) != len(offered)
            or turn["selected"] not in offered
            or receipts[size]["stage"] != PREFIX + turn["selected"]
            or type(turn["requests"]) is not dict
            or set(turn["requests"])
            not in (
                {owner, *cited.get(ref, [])},
                {owner, *cited.get(ref, [])}
                | requesters(
                    receipts[:size], report.get("check_sources", {}), turns[:index]
                ),
            )
            or any(
                r not in [None, "unavailable", *offered]
                for r in turn["requests"].values()
            )
        ):
            raise ValueError("Unbound specialist handoff")
    return turns


def deferred(history, receipts, offered):
    """Recall unanswered role requests. A later check by that role supersedes one."""
    last = {}
    for size, receipt in enumerate(receipts, 1):
        if receipt["stage"].startswith(PREFIX):
            last[receipt["stage"].removeprefix(PREFIX)] = size
    waiting = {
        target
        for turn in history
        for target in turn["requests"].values()
        if target in CHECKS and last.get(target, 0) <= turn["size"]
    }
    return [role for role in offered if role in waiting]


def waiting_roles(history, receipts, sources_by_ref, offers):
    """Keep row references inside the pilot. Send only role-level hints."""
    from gabriel.identity.hunt_followup import outcomes

    pending = outcomes(receipts, sources_by_ref, history)
    return [
        role
        for role, source in offers.items()
        if role in CHECKS
        and any(
            target == role and previous == source and answer is None
            for (_, target), (previous, answer) in pending.items()
        )
    ]
