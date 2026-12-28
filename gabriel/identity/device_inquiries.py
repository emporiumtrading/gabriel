"""Case-local draft explanations. Only the validated role can influence routing."""
from pathlib import Path
import re
from time import monotonic
from uuid import uuid4

from gabriel.identity.device_review import discard
from gabriel.identity.field_review import RESUME_FIELDS
from gabriel.identity import token_review
from gabriel.identity.hermes_dispatch import ROLES, publish, read

PATH_MATCH = "Network step and sender share a trace, host, account and time"
PATH_PERMISSIONS = {
    "denied": "Matching sender and receipt with reported denial",
    "approved": "Matching sender and receipt with reported approval",
    "unknown": "Matching sender and receipt without verified permission",
}
PATH_FIELDS = {
    "networkOperation": ("incident_scoping", "network record", "operation identifier"),
    "networkDestination": ("incident_scoping", "network record", "destination"),
    "receiptObject": ("dfir_evidence", "independent receipt", "object identifier"),
    "receiptDestination": ("dfir_evidence", "independent receipt", "destination"),
    "authorizationRequest": (
        "identity_access",
        "authorization record",
        "request identifier",
    ),
    "authorizationDestination": (
        "identity_access",
        "authorization record",
        "destination",
    ),
}

RESUME_CHECKS = {**PATH_FIELDS, **RESUME_FIELDS, **token_review.RESUME_CHECKS}


def path_answer(observations, decision):
    """Use a model-selected comparison without accepting invented facts or actions."""
    if type(decision) is not dict or set(decision) != {"permission", "comparison"}:
        return
    state, check = decision["permission"], decision["comparison"]
    if type(state) is not str or PATH_PERMISSIONS.get(state) != observations[1]:
        return
    if type(check) is not str or check not in PATH_FIELDS:
        return
    recipient, record, field = PATH_FIELDS[check]
    if recipient == "identity_access":
        routine, concern = {
            "denied": (
                "The denial may concern another request.",
                "The reported operation may fall under the denial.",
            ),
            "approved": (
                "The approval may cover this operation.",
                "The reported operation may exceed the approved scope.",
            ),
            "unknown": (
                "An approval record may be missing.",
                "The reported operation may lack authorization.",
            ),
        }[state]
    elif recipient == "incident_scoping":
        routine = "A concurrent job may explain the shared trace."
        concern = (
            "The reported network operation may be part of the transfer under review."
        )
    else:
        routine = "Mirrored logs may explain the matching reports."
        concern = "An independent receipt may corroborate the reported transfer."
    return dict(
        recipient=recipient,
        routine=routine,
        concern=concern,
        question=f"Does the {record} show the same {field} as the sender record?",
    )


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
        and (
            any(set(pair) <= domain for domain in DOMAINS)
            or (pair[0] == PATH_MATCH and pair[1] in PATH_PERMISSIONS.values())
        )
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

        for delivery in (report or {}).get("deliveries", ()):
            lead = delivery.get("trace_lead")
            if not lead or delivery["state"] != "reported_delivery":
                continue
            # Citing a path alone cannot support an authorization statement.
            # Keep both sets of local references outside the model packet.
            observations = (PATH_MATCH, PATH_PERMISSIONS[delivery["authority"]])
            sources = (tuple(lead["evidence"]), tuple(delivery["evidence"]))
            refs = tuple(dict.fromkeys(ref for group in sources for ref in group))
            positions = tuple(
                (ref, tuple(rows))
                for ref, rows in delivery.get("positions", {}).items()
            )
            yield ("dfir_evidence", observations, refs, sources, positions)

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
                if key[1][0] == PATH_MATCH:
                    answer = path_answer(key[1], answer)
                elif valid_answer(answer) and answer["recipient"] != key[0]:
                    answer = None
                self.results[key] = answer if valid_answer(answer) else None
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
                **(
                    dict(
                        observation_evidence=[list(group) for group in key[3]],
                        transfer_positions={ref: list(rows) for ref, rows in key[4]},
                    )
                    if key[1][0] == PATH_MATCH
                    else {}
                ),
            )
            for key in dict.fromkeys(self.tasks(report))
            if (a := self.results.get(key))
        ]
