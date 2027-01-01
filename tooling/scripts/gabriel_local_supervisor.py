"""Private operator-run Hermes bridge. No provider, browser handle or credential in Hermes."""
import json
from pathlib import Path
import re
import select
import subprocess
from urllib.parse import urlsplit

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.operation_review import ACTIONS as OPERATION_ACTIONS
from gabriel.identity.hunt_reasoning import OBSERVATIONS
from gabriel.identity.surface_memory import SurfaceMemory
from gabriel.identity.page_context import SECTIONS, section
from gabriel.hermes.local_supervisor import REVISION

ROOT = Path(__file__).resolve().parents[2]


ALLOWED = {"review " + part for part in SECTIONS} | {
    "review section",
    "inspect resource groups for file activity",
    "inspect access groups for identity activity",
}
WINDOW_OPTIONS = [
    "review ordered login with named destination",
    "review login with matching share activity",
]
ALLOWED.update(WINDOW_OPTIONS)
ALLOWED.update(OPERATION_ACTIONS.values())
ALLOWED.update("delegate " + role for role in ROLES)
SIGNALS = frozenset(
    "audit_clear process_review explicit_auth registry process_access account_change failed_login process network file dns login other".split()
)


class Supervisor:
    def __init__(self, image, model, root, case, origins, *, blind=True):
        if (
            not re.fullmatch(r"sha256:[a-f0-9]{64}", image)
            or not 1 <= len(origins) <= 8
        ):
            raise ValueError("Unverified runtime or tab count")
        self.origins = tuple(origins)
        self.model = str(Path(model).resolve(strict=True))
        self.memory = SurfaceMemory(root, case, json.dumps(sorted(origins)))
        self.blind = blind
        self.history = (
            [] if blind else self.memory.read().get("decisions", {}).get("steps", [])
        )
        if (
            type(self.history) is not list
            or len(self.history) > 32
            or any(type(v) is not str or v not in ALLOWED for v in self.history)
        ):
            raise ValueError("Invalid priority history")
        self.log = []
        self.worker = None
        self.image = image

    def _read(self, timeout):
        if not select.select([self.worker.stdout], [], [], timeout)[0]:
            raise TimeoutError("Hermes deadline")
        msg = json.loads(self.worker.stdout.readline(8193))
        if "error" in msg:
            raise RuntimeError("Native Hermes turn failed")
        return msg

    def _send(self, **packet):
        self.worker.stdin.write((json.dumps(packet) + "\n").encode())
        self.worker.stdin.flush()

    def __enter__(self):
        self.worker = subprocess.Popen(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "-i",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,size=128m",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--memory=1g",
                "--cpus=2",
                "-v",
                str(ROOT / "gabriel/hermes/local_supervisor.py") + ":/supervisor.py:ro",
                "--entrypoint",
                "/opt/hermes/.venv/bin/python",
                self.image,
                "-B",
                "/supervisor.py",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            bufsize=0,
        )
        try:
            if self._read(180) != {"ready": REVISION}:
                raise RuntimeError("Unexpected Hermes runtime")
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *args):
        if self.worker:
            self.worker.stdin.close()
            try:
                self.worker.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.worker.terminate()
                self.worker.wait(timeout=8)
            self.worker.stdout.close()
            self.worker = None

    def choose(self, options, summary, check):
        check()
        if (
            not self.worker
            or (
                len(self.log) >= 60
                and not all(x.startswith("delegate ") for x in options)
            )
            or not 1 <= len(options) <= 20
        ):
            raise RuntimeError("Supervisor unavailable or budget reached")
        if not all(x in ALLOWED for x in options):
            raise ValueError("Invalid choice")
        recent = self.history[-6:]
        if not all(
            type(x) is str and re.fullmatch("[a-z0-9_ -]{1,72}", x) for x in recent
        ):
            raise ValueError("Invalid memory")

        # Use human-readable role names in the local model prompt.
        def label(value):
            return value.replace("_", " ") if value.startswith("delegate ") else value

        prompt = (
            "You are Gabriel, the defensive blue team lead. Coordinate 13 specialists. Use only offered checks supported by evidence. Test alternative explanations and flag gaps. Recent priorities: "
            + ", ".join(recent)
            + ". "
            + summary
            + " Options: "
            + "; ".join(f"{i}: {label(x)}" for i, x in enumerate(options))
        )
        if len(prompt.encode()) > 5000:
            raise ValueError("Decision too large")
        self._send(prompt=prompt, count=len(options))
        if self._read(45) != {"inference": prompt}:
            raise RuntimeError("Unbound inference")
        try:
            check()
            answer = subprocess.run(
                [self.model],
                input=prompt + "\n",
                capture_output=True,
                text=True,
                timeout=45,
                check=True,
            ).stdout.strip()
            brief = None
            if answer.startswith("{") and summary.startswith("Investigation brief."):
                brief = json.loads(answer)
                if type(brief) is not dict or set(brief) != {
                    "index",
                    "hypothesis",
                    "alternative",
                    "test",
                }:
                    raise ValueError("Invalid investigation brief")
                selected = brief.pop("index")
                if type(selected) is not int or any(
                    type(line) is not str
                    or not line.strip()
                    or len(line) > 500
                    or not line.isprintable()
                    for line in brief.values()
                ):
                    raise ValueError("Invalid investigation brief")
                answer = str(selected)
            if not re.fullmatch("[0-9]{1,2}", answer) or int(answer) >= len(options):
                raise ValueError("Invalid on-device selection")
        except BaseException:
            # Discard a partially completed native exchange before another tab
            # can submit a prompt. No implicit choice on model failure.
            if self.worker and hasattr(self.worker, "stdin"):
                self.__exit__()
            raise
        self._send(index=int(answer))
        result = self._read(45)
        if type(result.get("decision")) is not int or result != {
            "decision": int(answer)
        }:
            raise RuntimeError("Decision mismatch")
        check()
        choice = options[int(answer)]
        if self.origins != ("workbench",):
            self.log.append(dict(selected=choice, options=options))
            if brief:
                self.log[-1]["brief"] = brief
        if choice.startswith("delegate ") or choice in OPERATION_ACTIONS.values():
            return int(answer)
        self.history = (self.history + [choice])[-32:]
        self.memory.update(
            [
                dict(
                    key="decisions",
                    kind="priority",
                    source=self.memory.scope,
                    destination=None,
                    visited=False,
                )
            ],
            blind=self.blind,
            steps=self.history,
        )
        return int(answer)

    def route(self, origin, queue, check):
        if origin not in self.origins or not all(section(origin, u) for u in queue):
            raise ValueError("Unapproved section")
        labels = [
            urlsplit(u).path.rstrip("/").split("/")[-1].lower() for u in queue[:20]
        ]
        options = [
            "review " + (label if label in SECTIONS else "section") for label in labels
        ]
        return self.choose(
            options, "Choose an unvisited view for telemetry coverage.", check
        )

    def stage(self, packet, check, *, comparison=None, handoff=None):
        check()
        if (
            set(packet["skills"]) != ROLES
            or any(type(n) is not int or n < 0 for n in packet["skills"].values())
            or (packet["signal"] is not None and packet["signal"] not in SIGNALS)
        ):
            raise ValueError("Unknown role or signal")
        choices = packet["supervision"]
        cited = packet.get("cited", [])
        if (
            type(cited) is not list
            or any(
                type(stage) is not str
                or stage not in choices
                or not stage.startswith("follow_open_")
                or stage.removeprefix("follow_open_") not in ROLES
                for stage in cited
            )
            or len(cited) != len(set(cited))
        ):
            raise ValueError("Invalid cited comparison")
        facts = packet.get("observations", [])
        if (
            type(facts) is not list
            or any(type(f) is not str or f not in OBSERVATIONS for f in facts)
            or len(facts) != len(set(facts))
        ):
            raise ValueError("Invalid observation vocabulary")
        context = (
            (
                "Investigation brief. Observed summaries: "
                + "; ".join(facts)
                + ". Treat each as a separate sample. "
            )
            if facts
            else ""
        )
        if comparison:
            from tooling.scripts.gabriel_comparison import summary as describe_test

            context += (
                " Local comparison: "
                + describe_test(comparison)
                + ". Shared labels are tentative. Seek a disconfirming check. "
            )
        if handoff:
            from tooling.scripts.gabriel_handoff import brief

            context += brief(handoff)
        if len(choices) == 1:
            return choices[0]
        prefix = (
            "follow_open_"
            if choices and choices[0].startswith("follow_open_")
            else "follow_"
        )
        if choices and all(
            c.startswith(prefix) and c[len(prefix) :] in ROLES for c in choices
        ):
            options = ["delegate " + c[len(prefix) :] for c in choices]
            summary = ""
            if prefix == "follow_open_":
                counts = packet.get("comparisons")
                if type(counts) != dict or set(counts) != set(choices):
                    raise ValueError("Missing comparison counts")
                lines = []
                for stage in choices:
                    values = counts[stage]
                    if (
                        type(values) != list
                        or len(values) != 4
                        or any(type(x) != int or not 0 <= x <= 50000 for x in values)
                    ):
                        raise ValueError("Invalid comparison counts")
                    lines.append(
                        stage[len(prefix) :].replace("_", " ")
                        + ": "
                        + ", ".join(map(str, values))
                        + (
                            " (specialist cited a related observation)"
                            if stage in cited
                            else ""
                        )
                        + (
                            " (earlier request still pending for this exact observation)"
                            if stage[len(prefix) :] in packet.get("waiting", [])
                            else ""
                        )
                    )
                summary = (
                    " Nearby tables with the same label on the device, prior windows on that device, previous checks by this role, new matches from those checks respectively. "
                    + "; ".join(lines)
                    + ". Nearby tables can overlap. Prefer cited rows when relevant. A citation is not corroboration. Seek new coverage."
                )
            return choices[
                self.choose(
                    options,
                    context
                    + "Choose the next unresolved comparison. Options are ranked by new device coverage and evidence. Identity checks earlier activity, scoping checks later activity, hunting compares files and DNS before public connections, malware checks network after resources, triage follows flagged programs, and DFIR compares available outbound counters with public connections."
                    + summary,
                    check,
                )
            ]
        if choices == ["window", "share_window"]:
            return choices[
                self.choose(
                    WINDOW_OPTIONS,
                    context
                    + "One identity review remains. Choose which destination has the best evidence for checking later activity. The share observation may coincide with the login.",
                    check,
                )
            ]
        if choices != ["resources", "access"]:
            raise ValueError("unexpected choices")
        missing = [k.replace("_", " ") for k, n in packet["skills"].items() if not n]
        summary = (
            "Observed lead: "
            + str(packet["signal"])
            + ". Roles missing evidence: "
            + ", ".join(missing)
            + ". Both checks are available. Access first can guide the resource check to a named login destination."
        )
        if not re.fullmatch("[a-zA-Z0-9_ :,.-]+", summary):
            raise ValueError("untrusted summary")
        return choices[
            self.choose(
                [
                    "inspect resource groups for file activity",
                    "inspect access groups for identity activity",
                ],
                context + summary,
                check,
            )
        ]

    def forget(self):
        self.memory.forget()
        self.history = []
        self.log = []


def workbench():
    """Run the private bridge for one Workbench installation, without network access."""
    import argparse
    import os
    from threading import Event
    from uuid import uuid4
    from gabriel.identity.hermes_dispatch import serve
    from tempfile import TemporaryDirectory

    parser = argparse.ArgumentParser(description=workbench.__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--queue", required=True, type=Path)
    args = parser.parse_args()
    info = args.queue.stat()
    if (
        args.queue.is_symlink()
        or not args.queue.is_dir()
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        parser.error("Use a private operator-owned queue directory")
    with TemporaryDirectory() as root, Supervisor(
        args.image, args.model, root, uuid4().hex, ["workbench"], blind=True
    ) as agent:
        print("Gabriel is ready for local Workbench delegation.", flush=True)
        serve(args.queue, agent, Event())


def specialist_round(model, report, check, progress=None, *, pending=()):
    """Use fresh native sessions. Only the cited observation travels to a peer."""
    from gabriel.identity.hunt_reasoning import (
        FOCUS,
        local_observations,
        LOCAL_OBSERVATIONS,
        guidance,
    )

    if report.get("replayed") is not True:
        raise ValueError("Verified replay required")
    evidence = local_observations(report)
    facts = list(evidence)
    if not facts or not set(facts) <= LOCAL_OBSERVATIONS:
        raise ValueError("No supported observations")
    from gabriel.identity.hunt_reasoning import observation_rows, supporting_roles

    refs = observation_rows(report, local=True)
    # One group can support several questions. Allocate work by exact overlap,
    # and retire a question only after a worker actually cites its source.
    outstanding = []
    for target in pending:
        indexes = {int(ref[1:]) - 1 for ref in supporting_roles(refs, target)}
        owner = target.get("role")
        if owner is not None and owner not in FOCUS:
            raise ValueError("Unknown pending specialist")
        if indexes:
            outstanding.append((owner, indexes))
    results = []
    # Independent reviewers select a relevant observation. The second member
    # of each pair tests the same evidence without seeing the first opinion.
    roles = list(FOCUS)
    for i, (role, question) in enumerate(FOCUS.items()):
        check()
        preceding = results[-1] if i % 2 else None
        prior = None
        if preceding and preceding["opinion"]:
            prior = [preceding["role"], preceding["opinion"]["reference"]]
        indexes = [int(prior[1][1:]) - 1] if prior else list(range(len(facts)))
        if not prior and outstanding:
            partner = roles[i + 1] if i % 2 == 0 and i + 1 < len(roles) else None
            relevant = [
                pool
                for owner, pool in outstanding
                if owner and owner in (role, partner)
            ]
            if relevant:
                indexes = sorted(set.union(*relevant))
            elif role != "telemetry_health" and i % 2 == 0:
                indexes = sorted(set.union(*(pool for _, pool in outstanding)))
        challenge = (
            " Challenge the evidence selected by " + prior[0].replace("_", " ") + "."
            if prior
            else ""
        )
        row = _review(model, role, question, challenge, facts, indexes, prior, check)
        results.append(row)
        if row["opinion"] and not prior:
            cited = int(row["opinion"]["reference"][1:]) - 1
            outstanding = [
                (owner, pool) for owner, pool in outstanding if cited not in pool
            ]
        if progress:
            progress(role, row["opinion"] is not None)
    return guidance(report, results, local=True), results


def _review(model, role, question, challenge, facts, indexes, prior, check):
    from gabriel.identity.hunt_reasoning import opinion

    options = "; ".join(f"{n}: {facts[j]}" for n, j in enumerate(indexes))
    task = (
        f"Investigation brief. Your specialty is {role.replace('_', ' ')}. "
        f"{question}{challenge} Select the observation to investigate. "
        "Use tentative language. Ask a defensive question. "
        f"Do not assume details beyond the sample. Options: {options}"
    )
    data = None
    for attempt in range(3):
        check()
        try:
            raw = subprocess.run(
                [model],
                input=task + "\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=45,
            )
            value = json.loads(raw.stdout)
            if type(value) is not dict or set(value) != {
                "index",
                "hypothesis",
                "alternative",
                "test",
            }:
                raise ValueError("Malformed response")
            selected = value["index"]
            if type(selected) is not int or not 0 <= selected < len(indexes):
                raise ValueError("Invalid reference")
            packet = dict(
                reference=f"E{indexes[selected]+1}",
                hypothesis=value["hypothesis"],
                alternative=value["alternative"],
                question=value["test"],
            )
            data = opinion(
                dict(finish_reason="stop", message=dict(content=json.dumps(packet))),
                facts,
            )
            break
        except (ValueError, subprocess.SubprocessError, OSError) as error:
            failure = {
                "unsupported certainty": "Use may or might and avoid statements of fact.",
                "duplicate explanations": "Give distinct possible causes.",
                "Invalid reference": "Select only a listed option number.",
            }.get(str(error), "Use two short tentative sentences and one question.")
            task = (
                f"Investigation brief. As {role.replace('_', ' ')}, {question} "
                f"{failure} The option index must be from 0 to {len(indexes)-1}. "
                "Avoid these words in explanations: confirmed, verified, observed, "
                "established, proves, proven, demonstrates. "
                + ("Begin with a possible benign explanation. " if attempt else "")
                + "Options: "
                + options
            )
    check()
    return dict(
        role=role,
        provider="local",
        model="On-device",
        prior=prior,
        status="review" if data else "unavailable",
        opinion=data,
    )


def review_returns(model, report, check, progress):
    """Send aggregate comparison outcomes back to the referring specialists."""
    from gabriel.identity.hunt_reasoning import FOCUS

    labels = {
        "compare_context_labels": "time-ordered label comparison",
        "verify_recurring_destination": "recurring destination comparison",
        "compare_outbound_counters": "outbound counter comparison",
    }
    comparisons = {
        (c["evidence"][-1], c["role"]): c
        for c in report["challenges"]
        if c["name"] in labels and c["evidence"]
    }
    from gabriel.identity.hunt_comparison import referrals

    by_role = referrals(report.get("comparison_review", {}))
    for event in report["focus_history"]:
        recipient = event["recipient"]
        comparison = comparisons[(event["ref"], recipient)]
        if recipient not in FOCUS:
            raise ValueError("Unknown recipient")
        outcome = (
            "new matches in sample" if comparison["links"] else "no new match in sample"
        )
        label = (
            f"{recipient.replace('_',' ')} {labels[comparison['name']]} with {outcome}"
        )
        for role in event["reviewers"]:
            if role not in FOCUS:
                raise ValueError("Unknown referring specialist")
            evidence = by_role.setdefault(role, {})
            evidence.setdefault(label, []).append(event["ref"])
    if report.get("live_handoffs") and report.get("check_sources"):
        from gabriel.identity.hunt_followup import outcomes

        answers = outcomes(
            report["receipts"], report["check_sources"], report["live_handoffs"]
        )
        for turn in report["live_handoffs"]:
            for sender, requested in turn["requests"].items():
                if sender not in FOCUS:
                    raise ValueError("Unknown requester")
                if requested in (None, "unavailable"):
                    continue
                source, answer = answers[turn["size"], requested]
                if not answer:
                    continue
                result = comparisons[answer, requested]
                if result.get("conflicts"):
                    status = "overlapping connections complicate attribution"
                elif not report["receipts"][int(answer[1:]) - 1]["rows"]:
                    status = "empty sample"
                else:
                    status = "new matches" if result["links"] else "no new match"
                label = f"Your requested {labels[result['name']]} returned {status}"
                citations = by_role.setdefault(sender, {}).setdefault(label, [])
                for ref in (source, answer):
                    if ref not in citations:
                        citations.append(ref)
    returned = []
    for role, evidence in by_role.items():
        check()
        progress(role, True)
        facts = list(evidence)
        question = (
            FOCUS[role] + " Reassess the returned check. A label match cannot prove "
            "identity. No new match cannot exclude activity. What evidence would settle this?"
        )
        row = _review(
            model, role, question, "", facts, list(range(len(facts))), None, check
        )
        returned.append({"sources": evidence, "review": row})
    return returned


if __name__ == "__main__":
    workbench()
