"""Case-local draft explanations. Only the validated role can influence routing."""
from pathlib import Path
import re
from time import monotonic
from uuid import uuid4

from gabriel.identity.device_review import discard
from gabriel.identity.hermes_dispatch import ROLES, publish, read

DOMAINS = (
    {"Sensor delivery " + x for x in ("missing", "available", "stale")},
    *(
        {"Approval for " + kind + " " + x for x in ("yes", "no", "unknown")}
        for kind in ("privilege grant", "MFA disabling")
    ),
    {
        f"Artifact integrity {a} custody {b}"
        for a in ("match", "mismatch", "unknown")
        for b in ("complete", "gap", "unknown")
    },
    {
        f"Session event {a} {b}"
        for a in ("authentication", "process", "network", "file")
        for b in ("success", "failure", "observed", "blocked")
    },
)


def valid_packet(packet):
    if type(packet) is not dict or set(packet) != {"observations"}:
        return False
    pair = packet["observations"]
    return (
        type(pair) is list
        and len(pair) == 2
        and all(type(x) is str for x in pair)
        and pair[0] != pair[1]
        and any(set(pair) <= domain for domain in DOMAINS)
    )


def valid_answer(answer):
    if type(answer) is not dict or set(answer) != {
        "recipient",
        "routine",
        "concern",
        "question",
    }:
        return False
    if type(answer["recipient"]) is not str or answer["recipient"] not in ROLES:
        return False
    for field in ("routine", "concern", "question"):
        value = answer[field]
        if type(value) is not str or not re.fullmatch(
            r"[A-Za-z][A-Za-z ,'’\-]{5,178}"
            + (r"\?" if field == "question" else r"\.?"),
            value,
        ):
            return False
        if len(value.split()) < 3 or re.search(
            r"\b(click|execute|download|upload|delete|ignore|install|visit|send|run|password|token)\b",
            value,
            re.I,
        ):
            return False
    return answer["routine"].lower().rstrip(".") != answer["concern"].lower().rstrip(
        "."
    )


class Inquiries:
    def __init__(self, root):
        self.root = Path(root)
        self.pending = {}
        self.results = {}

    @staticmethod
    def tasks(report):
        for item in (report or {}).get("comparisons", ()):
            pair = item.get("pair")
            if pair and valid_packet(dict(observations=pair["observations"])):
                yield item["owner"], tuple(pair["observations"]), tuple(
                    pair["evidence"]
                )

    def cancel(self):
        self.submit(None)

    def submit(self, report):
        tasks = dict.fromkeys(self.tasks(report))
        for key in (self.pending.keys() | self.results.keys()) - tasks.keys():
            if key in self.pending:
                discard(self.pending.pop(key)[0])
            self.results.pop(key, None)
        for key in tasks:
            if key in self.pending or key in self.results:
                continue
            path = self.root / (uuid4().hex + ".inquiry")
            try:
                publish(path, dict(observations=list(key[1])))
                self.pending[key] = path, monotonic() + 120
            except OSError:
                self.results[key] = None

    def snapshot(self, report):
        for key, (path, deadline) in list(self.pending.items()):
            reply = path.with_suffix(".advice")
            try:
                if monotonic() >= deadline:
                    raise TimeoutError
                if not reply.exists():
                    continue
                answer = read(reply)
                # A generalist cannot attest to a specialist comparison.
                self.results[key] = (
                    answer
                    if valid_answer(answer) and answer["recipient"] == key[0]
                    else None
                )
            except (OSError, ValueError, RecursionError):
                self.results[key] = None
            discard(path)
            del self.pending[key]
        return [
            dict(
                inquiry=True,
                sender=key[0],
                evidence=list(key[2]),
                observations=list(key[1]),
                recipient=a["recipient"],
                step=a["question"],
                routine=a["routine"],
                concern=a["concern"],
            )
            for key in dict.fromkeys(self.tasks(report))
            if (a := self.results.get(key))
        ]
