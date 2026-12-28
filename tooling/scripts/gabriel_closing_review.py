"""Local model review of evidence alternatives. No browser or action interface."""
import json
import re
import subprocess

from gabriel.identity.hunt_brief import (
    TOPICS,
    PRIORITIES,
    topics,
    menu,
    binding,
    restore,
)
from gabriel.identity.team_instruction import LESSONS


def measurements(report):
    """Explain exactly which observations intersect, without sharing identifiers."""
    lines = []
    review = report.get("comparison_review", {})
    paths = review.get("extended", {}).get("paths", [])
    if paths:
        lines.append(
            f"Longest current timeline spans {max(len(p['references']) for p in paths)} groups. "
            f"{sum(p['tied'] for p in paths)} displayed endpoints have equally long alternatives. "
            "Length is not independent corroboration. Recheck session boundaries."
        )
    connections = set()
    counters = set()
    ambiguous = set()
    for check in report["challenges"]:
        if check["name"] == "test_ordered_resource_and_network_groups":
            connections.update(path[-1] for path in check["links"])
            metrics = check["metrics"]
            for field, label in (
                ("reviewed_pairs", "device and program pairs examined"),
                ("ordered_pairs", "strictly ordered pairs"),
                ("timing_unresolved", "pairs with timing unresolved"),
            ):
                n = metrics[field]
                if type(n) is not int or n < 0:
                    raise ValueError("Invalid comparison count")
                lines.append(f"{label}: {n}")
        elif check["name"] == "compare_outbound_counters":
            for connection, counter in check["links"]:
                if counter in check.get("conflicts", {}):
                    ambiguous.add(counter)
                else:
                    counters.add(connection)
    if connections:
        lines.append(
            "Strictly ordered observations are usable leads. They establish timing without identifying a process instance"
        )
    if ambiguous:
        lines.append(f"counters shared by competing connections: {len(ambiguous)}")
    lines.extend(
        [
            f"ordered connections with matching counter evidence: {len(connections & counters)}",
            f"ordered connections without matching counters: {len(connections - counters)}",
            f"positive counter groups outside any ordered program path: {len(counters - connections)}",
        ]
    )
    return "; ".join(lines) + ". "


def timing(receipts, refs):
    """Describe order without exposing event times or subject labels."""
    spans = []
    for ref in refs[:3]:
        match = re.fullmatch(r"Q([1-9][0-9]*) row ([1-9][0-9]*)", ref)
        if not match:
            raise ValueError("Invalid sequence citation")
        row = receipts[int(match[1]) - 1]["rows"][int(match[2]) - 1]
        start, end = row["starttime"], row["endtime"]
        if type(start) is not int or type(end) is not int or end < start:
            raise ValueError("Invalid sequence timing")
        spans.append((start, end))
    gaps = [b[0] - a[1] for a, b in zip(spans, spans[1:])]
    if len(gaps) != 2 or not all(1 <= gap <= 900 for gap in gaps):
        raise ValueError("Sequence order unavailable")
    return f" The three groups are separated by {gaps[0]} and {gaps[1]} seconds with no overlap."


def close_review(model, report, check, progress):
    entries = topics(report)
    options = menu(entries)
    evidence = []
    matrix = []
    from gabriel.identity.hunt_comparison import CLASSES

    for i, (kind, refs) in enumerate(entries):
        label, alternative, action, _ = TOPICS[kind]
        if kind in {
            "account_activity",
            "program_activity",
            "program_with_counter",
            "sequence",
        }:
            label += "." + timing(report["receipts"], refs)
        if kind == "sequence":
            # Only categories from the comparison engine may be shared.
            chain = next(
                c
                for c in report["comparison_review"]["chains"]
                if c["references"] == refs
            )
            allowed = CLASSES | {
                "program",
                "flagged program",
                "process",
                "registry",
                "process access",
                "resource",
                "connection",
                "explicit credential use",
                "remote login",
            }
            if all(s in allowed for s in chain["stages"]):
                label += " (" + " then ".join(chain["stages"]) + ")"
        ordered = kind in {
            "program_activity",
            "program_with_counter",
            "account_activity",
            "sequence",
        }
        matrix.append(
            f"Evidence {i}: observed lead={kind != 'coverage'}, "
            f"ordered sequence={ordered}, "
            f"outbound counter unique to that sequence={kind == 'program_with_counter'}."
        )
        evidence.append(
            f"Evidence {i}: {label}. Alternative: {alternative} Test: {action}"
        )
    criteria = {
        "prompt_review": "I found BOTH an ordered path AND a positive counter on its exact connection",
        "investigate": "I found a specific lead without independent support for urgent escalation",
        "verify_source": "Source uncertainty prevents identifying any specific lead",
        "insufficient_evidence": "No evidence path is available",
    }
    if (0, "verify_source") in options and entries[0][0] != "coverage":
        # Name the specific observations that distinguish an open lead
        # from uncertainty about collection alone.
        criteria["investigate"] = (
            "Observed lead=True. A measurable sequence or a counter exists, "
            "but the two are not corroborated together"
        )
        criteria["verify_source"] = "Observed lead=False. No measured sequence and no positive counter"
    choices = "; ".join(
        f"{j}: evidence {i}, {criteria[p]}. {PRIORITIES[p]}"
        for j, (i, p) in enumerate(options)
    )
    context = (
        "Choose the one statement supported by the evidence. Treat candidates as "
        "separate events. Never combine a counter from another connection with a path. "
        "A measured ordered pair is a specific lead even with incomplete collection. "
        "One counter alone is a lead. An ordered path alone is also a lead. "
        "Neither alone meets both requirements for urgent review. "
        "An ordered path WITH a matching counter needs prompt review even though "
        "the contents and intent are unknown. Missing context is not proof of safety. "
        + (
            "Collection is partial. Omitted sources do not invalidate timing already measured. "
            if report["disposition"]["incomplete"]
            else ""
        )
        + " ".join(evidence)
        + " Measured intersections: "
        + measurements(report)
        + " Options: "
        + choices
        + " Compare all rows before deciding. Prioritize the strongest supported row. "
        + "If a lead is observed, investigate it even when the source needs additional checks. "
        "Use source verification alone only if no lead is observed. "
        + " ".join(matrix)
        + " Compare each row independently. If any one row has both ordered sequence=True "
        "and outbound counter unique to that sequence=True, prioritize that row even if "
        "a different lead lacks a counter. Otherwise keep separate observations separate."
    )
    saved = dict(binding=binding(report, entries))
    for speaker, role in (
        ("lead", "incident_scoping"),
        ("challenge", "dfir_evidence"),
        ("decision", "gabriel"),
    ):
        check()
        progress(role)
        if speaker == "decision":
            instruction = (
                f"Gabriel, independently decide. Incident Scoping chose option {saved['lead']}. "
                f"DFIR chose option {saved['challenge']}. Opinions are not additional evidence. "
            )
            if all(
                options[saved[k]][1] == "verify_source" for k in ("lead", "challenge")
            ):
                instruction += (
                    "Challenge both reviewers. Is there a concrete lead already measured? "
                    "Distinguish an unanswered question about attribution from a missing observation. "
                    "Check whether any specific measurement actually failed. "
                )
        else:
            instruction = f"You are {role.replace('_',' ')}. {LESSONS[role][1]} "
            if speaker == "challenge":
                instruction += (
                    "Seek the weakest evidence link and a disconfirming test. "
                )
        prompt = "Closing evidence review. " + instruction + context
        if len(prompt.encode()) > 6900:
            return None
        try:
            answer = subprocess.run(
                [model],
                input=prompt + "\n",
                capture_output=True,
                text=True,
                timeout=45,
                check=True,
            )
            index = json.loads(answer.stdout)
            if type(index) is not int or not 0 <= index < len(options):
                return None
            saved[speaker] = index
        except (ValueError, subprocess.SubprocessError, OSError):
            return None
        finally:
            check()
    return restore(report, saved)
