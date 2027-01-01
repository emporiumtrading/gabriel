"""Session-only questions may rank approved views but never change findings."""
from pathlib import Path
from time import monotonic
from uuid import uuid4

from gabriel.identity.hermes_dispatch import ROLES, publish, read
import json
from gabriel.identity.role_lessons import SKILL_INPUTS

CHECKS = frozenset(
    json.loads(Path(__file__).with_name("evidence_centroids.json").read_text())[
        "skills"
    ]
)


# All model choices are questions. None invokes a tool or changes severity.
QUESTIONS = {
    "telemetry_health": (
        "Check the last complete interval on each sensor",
        "Compare source timestamps with ingestion time",
        "Verify any planned interruption",
        "Request independent delivery receipts",
    ),
    "alert_triage": (
        "Compare severity with the affected asset",
        "Group duplicate notifications by source ID",
        "Check the exact maintenance exception",
        "Request the original alert history",
    ),
    "incident_scoping": (
        "Verify which entities share an identifier",
        "Compare earliest and latest verified events",
        "Compare scope with the approved project",
        "Request a second source for the timeline",
    ),
    "threat_intelligence": (
        "Check the indicator validity period",
        "Verify publisher and collection date",
        "Check for reassignment or shared hosting",
        "Request independent indicator records",
    ),
    "threat_hunting": (
        "Compare observed behavior with a normal baseline",
        "Check the order of related events",
        "Verify the administrative task and scope",
        "Request a second behavioral source",
    ),
    "dfir_evidence": (
        "Compare acquisition digests",
        "Trace custody transitions",
        "Check for authorized repackaging",
        "Request the original collection receipt",
    ),
    "detection_engineering": (
        "Compare expected and observed matches",
        "Check for parser or rule drift",
        "Verify approved exception scope",
        "Request positive and negative controls",
    ),
    "exposure_vulnerability": (
        "Verify actual reachability",
        "Compare installed and affected versions",
        "Check whether a compensating control applies",
        "Request current inventory evidence",
    ),
    "identity_access": (
        "Compare the principal and device with enrollment",
        "Check session timing against privilege changes",
        "Verify the access grant and expiry",
        "Request an independent authentication record",
    ),
    "cloud_supply_chain": (
        "Check the deployed workload identity",
        "Compare build provenance with the release",
        "Verify the exact change manifest",
        "Request control plane audit records",
    ),
    "response_remediation": (
        "Verify the proposed target and dependencies",
        "Check rollback readiness",
        "Verify who authorized the action",
        "Request the action receipt",
    ),
    "recovery_learning": (
        "Compare restored state with a trusted baseline",
        "Check for recurrence after restoration",
        "Verify the approved restore point",
        "Request service validation results",
    ),
    "malware_memory_exploit": (
        "Compare the sample with a known reference",
        "Check memory acquisition integrity",
        "Verify legitimate instrumentation",
        "Request independent behavioral observations",
    ),
}


# Question index selects an evidence domain, never a destination or action.
# The room must separately discover and authorize a matching read-only view.
REVIEWERS = {
    "telemetry_health": (
        "telemetry_health",
        "incident_scoping",
        "identity_access",
        "dfir_evidence",
    ),
    "alert_triage": (
        "exposure_vulnerability",
        "alert_triage",
        "detection_engineering",
        "alert_triage",
    ),
    "incident_scoping": (
        "identity_access",
        "incident_scoping",
        "cloud_supply_chain",
        "threat_hunting",
    ),
    "threat_intelligence": (
        "threat_intelligence",
        "dfir_evidence",
        "exposure_vulnerability",
        "threat_intelligence",
    ),
    "threat_hunting": (
        "threat_hunting",
        "incident_scoping",
        "identity_access",
        "threat_hunting",
    ),
    "dfir_evidence": (
        "dfir_evidence",
        "dfir_evidence",
        "identity_access",
        "dfir_evidence",
    ),
    "detection_engineering": (
        "detection_engineering",
        "telemetry_health",
        "identity_access",
        "detection_engineering",
    ),
    "exposure_vulnerability": (
        "exposure_vulnerability",
        "exposure_vulnerability",
        "response_remediation",
        "exposure_vulnerability",
    ),
    "identity_access": (
        "identity_access",
        "incident_scoping",
        "identity_access",
        "threat_hunting",
    ),
    "cloud_supply_chain": (
        "identity_access",
        "cloud_supply_chain",
        "cloud_supply_chain",
        "identity_access",
    ),
    "response_remediation": (
        "response_remediation",
        "recovery_learning",
        "identity_access",
        "dfir_evidence",
    ),
    "recovery_learning": (
        "recovery_learning",
        "threat_hunting",
        "recovery_learning",
        "telemetry_health",
    ),
    "malware_memory_exploit": (
        "malware_memory_exploit",
        "dfir_evidence",
        "identity_access",
        "threat_hunting",
    ),
}


QUESTION_OWNERS = {
    step: REVIEWERS[sender][index]
    for sender, steps in QUESTIONS.items()
    for index, step in enumerate(steps)
}


def assignment_text(plan):
    question = plan["specialist_question"]
    sender = question["sender"].replace("_", " ").title()
    recipient = question["recipient"].replace("_", " ").title()
    text = f'{sender} asked {recipient} · {question["step"]}.'
    if plan.get("lead") and plan["lead"] != question["recipient"]:
        text += f' Gabriel also suggested {plan["lead"].replace("_", " ").title()}.'
    return ("Resumed from prior case evidence · " if plan.get("resumed_referral") else "") + text


def next_question(offered, report):
    """Keep active investigations ahead of ordinary specialist referrals."""
    if not offered or any(
        q.get("inquiry") or q.get("challenge") or q.get("handoff") for q in offered
    ):
        return None
    if any(item["state"] == "prompt_review" for item in report["priorities"]):
        return None
    by_ref = {s["evidence"]: i for i, s in enumerate(report["sources"])}
    candidates = [
        q for q in offered
        if q["step"] in QUESTIONS.get(q["sender"], ())
        and QUESTION_OWNERS[q["step"]] == q["recipient"]
        and q["evidence"] and set(q["evidence"]) <= by_ref.keys()
    ]
    if candidates:
        return min(candidates, key=lambda q: (
            {"urgent_review": 0, "visibility_gap": 1, "review": 2}.get(
                report["roles"][q["sender"]]["priority"], 3
            ),
            min(by_ref[ref] for ref in q["evidence"]),
        ))


def referrals(ready):
    for sender, answer in ready.items():
        index = QUESTIONS[sender].index(answer["step"])
        yield dict(
            sender=sender,
            recipient=REVIEWERS[sender][index],
            step=answer["step"],
            evidence=list(answer["evidence"]),
        )


def options(role):
    return QUESTIONS[role]


TRACE_DELIVERY = "matched_trace_and_delivery"

CONTINUITY_CHECK = "verify_extended_trace_collection_continuity"

BRANCH_CHECKS = {
    "threat_hunting": "shared_parent_with_failed_and_successful_operations",
    "incident_scoping": "successful_sibling_requires_independent_scope_review",
    "identity_access": "reported_parent_child_account_change",
}


def branch_support(report, role):
    name = CONTINUITY_CHECK if role == "telemetry_health" else BRANCH_CHECKS.get(role)
    if not name:
        return {}
    owner = "incident_scoping" if role == "threat_hunting" else role
    refs = {}
    support = set()
    for trace in report.get("traces", ()):
        for check in trace.get("checks", ()):
            if check["owner"] != owner:
                continue
            refs.update(dict.fromkeys(check["evidence"]))
            rows = trace.get("observations", trace["steps"])
            steps = (rows[n - 1] for n in check["steps"])
            support.add(tuple(
                (step["category"], step["outcome"], step["time"], tuple(step["evidence"]))
                for step in steps
            ))
    if not support:
        return {}
    return {name: dict(evidence=list(refs), support=frozenset(support))}


# The room measures this check directly by comparing sender, recipient and
# approval records. A delivery is not a privileged-access change.
DELIVERY_CHECKS = {
    "denied": "matched_delivery_permission_denied",
    "unknown": "matched_delivery_permission_unknown",
    "approved": "matched_delivery_permission_approved",
}


def valid(packet):
    if type(packet) is not dict or set(packet) != {
        "role",
        "priority",
        "checks",
        "basis",
        "conflict",
    }:
        return False
    role = packet["role"]
    checks = packet["checks"]
    return (
        type(role) is str
        and role in ROLES
        and packet["priority"] in ("urgent_review", "review", "visibility_gap")
        and packet["basis"]
        in ("prompt_review", "check_scope", "gap", "reported_approved", "other")
        and type(packet["conflict"]) is bool
        and type(checks) is list
        and 1 <= len(checks) <= 4
        and all(
            type(c) is str
            and (
                c in CHECKS
                or c == SKILL_INPUTS[role][0]
                or c == BRANCH_CHECKS.get(role)
                or (role == "telemetry_health" and c == CONTINUITY_CHECK)
                or (role == "dfir_evidence" and c == TRACE_DELIVERY)
                or (role == "identity_access" and c in DELIVERY_CHECKS.values())
            )
            for c in checks
        )
        and len(set(checks)) == len(checks)
    )


def discard(path):
    for item in (path, path.with_suffix(".advice")):
        try:
            item.unlink(missing_ok=True)
        except OSError:
            pass


class Reviews:
    def __init__(self, root):
        self.root = Path(root)
        self.pending = {}
        self.results = {}
        self.bindings = {}
        self.origins = {}
        self.in_flight = {}

    def cancel(self):
        for path, _, _ in self.pending.values():
            discard(path)
        self.pending.clear()
        self.results.clear()
        self.bindings.clear()
        self.origins.clear()
        self.in_flight.clear()

    @staticmethod
    def inputs(report):
        from gabriel.identity.catalog_skills import SKILLS

        for role, row in report["roles"].items():
            runs = [row["skill"], *row["additional_skills"]]
            by_name = {
                r["name"]: r
                for r in runs
                if r["executed"]
                and r["evidence"]
                and (
                    SKILLS.get(r["name"]) == role or r["name"] == SKILL_INPUTS[role][0]
                )
            }
            # Group by measured permission outcome, retaining separate row
            # support so a shared page cannot mask withdrawn evidence.
            measured = {}
            if role == "identity_access":
                for state, name in DELIVERY_CHECKS.items():
                    rows = [
                        d
                        for d in report.get("deliveries", ())
                        if d["state"] == "reported_delivery"
                        and d["authority"] == state
                        and d["sides"].get("sender")
                        and d["sides"].get("receiver")
                        and d["evidence"]
                    ]
                    if rows:
                        measured[name] = dict(
                            evidence=list(
                                dict.fromkeys(
                                    ref for d in rows for ref in d["evidence"]
                                )
                            ),
                            support=frozenset(
                                (ref, tuple(d.get("positions", {}).get(ref, ())))
                                for d in rows
                                for ref in d["evidence"]
                            ),
                        )
            authority = next((k for k, name in DELIVERY_CHECKS.items() if name in measured), None)
            if role == "dfir_evidence":
                links = [
                    (d["trace_lead"], d.get("positions", {}))
                    for d in report.get("deliveries", ()) if "trace_lead" in d
                ]
                if links:
                    measured[TRACE_DELIVERY] = dict(
                        evidence=list(dict.fromkeys(
                            ref for link, _ in links for ref in link["evidence"]
                        )),
                        support=frozenset(
                            (link["trace"], tuple(link["steps"]), tuple(
                                (ref, tuple(positions.get(ref, ()))) for ref in link["evidence"]
                            ))
                            for link, positions in links
                        ),
                    )
            measured.update(branch_support(report, role))
            by_name = {**measured, **by_name}
            if not by_name:
                continue
            checks = list(by_name)[:4]
            packet = dict(
                role=role,
                checks=checks,
                priority=row["priority"],
                basis=next(
                    (
                        r["state"]
                        for r in report.get("priorities", [])
                        if r["owner"] == role
                    ),
                    "other",
                ),
                conflict=bool(row.get("peer_review", {}).get("disputed")),
            )
            if measured and packet["priority"] not in ("urgent_review", "visibility_gap"):
                packet["priority"] = "review"
            if authority:
                if authority == "denied":
                    packet["priority"] = "urgent_review"
                if packet["basis"] != "prompt_review":
                    packet["basis"] = {
                        "denied": "prompt_review",
                        "unknown": "check_scope",
                        "approved": "reported_approved",
                    }[authority]
            if not valid(packet):
                continue
            refs = list(
                dict.fromkeys(ref for c in checks for ref in by_name[c]["evidence"])
            )
            # Preserve which check cited which view, even if the union of
            # references stays the same after an evidence reassignment.
            support = {
                c: measured[c]["support"]
                if c in measured
                else frozenset(by_name[c]["evidence"])
                for c in checks
            }
            yield role, (packet, refs, support)

    @staticmethod
    def supported(original, current):
        packet, _, cited = original
        return packet == current[0] and all(
            refs <= current[2].get(name, frozenset()) for name, refs in cited.items()
        )

    def matching(self, report):
        """An open question may outlive additional evidence, never its basis."""
        self.snapshot()
        return {
            role: self.results[role]
            for role, binding in self.inputs(report)
            if role in self.origins and self.supported(self.origins[role], binding)
        }

    def submit(self, report):
        ready = self.matching(report)
        bindings = dict(self.inputs(report))
        # A busy tab must not continually restart another worker's unchanged
        # request. Keep the original per-check support and the original deadline.
        for role in list(self.pending):
            if role in bindings and self.supported(
                self.in_flight[role], bindings[role]
            ):
                continue
            discard(self.pending.pop(role)[0])
            del self.in_flight[role]
        self.origins = {role: self.origins[role] for role in ready}
        self.results = {}
        self.bindings = bindings
        for role, binding in bindings.items():
            if role in self.pending:
                continue
            packet, refs, _ = binding
            if role in ready:
                # The model saw the same packet. Never attach its response
                # to material that arrived after the question was asked.
                self.results[role] = ready[role]
                continue
            path = self.root / (uuid4().hex + ".specialist")
            try:
                publish(path, packet)
                self.pending[role] = path, refs, monotonic() + 120
                self.in_flight[role] = binding
            except OSError:
                self.results[role] = dict(state="unavailable", reason="queue_write")

    def snapshot(self):
        for role, (path, refs, deadline) in list(self.pending.items()):
            reply = path.with_suffix(".advice")
            try:
                if monotonic() >= deadline:
                    raise TimeoutError
                if not reply.exists():
                    continue
                index = read(reply)
                if type(index) is not int or not 0 <= index < 4:
                    raise ValueError
                self.origins[role] = self.in_flight[role]
                self.results[role] = dict(
                    state="ready", step=options(role)[index], evidence=refs
                )
            except TimeoutError:
                self.results[role] = dict(state="unavailable", reason="deadline")
            except OSError:
                self.results[role] = dict(state="unavailable", reason="queue_read")
            except (ValueError, RecursionError):
                self.results[role] = dict(state="unavailable", reason="invalid_reply")
            discard(path)
            del self.pending[role]
            del self.in_flight[role]
        return dict(pending=len(self.pending), results=dict(self.results))


# A second pass tests a competing explanation, never an incident verdict.
CHALLENGES = (
    (
        "telemetry_health",
        "Could missing telemetry explain the result? Check sensor coverage and delivery.",
    ),
    (
        "identity_access",
        "Could an approved change explain the result? Check authorization and scope.",
    ),
    (
        "incident_scoping",
        "Could unrelated events have been grouped together? Compare timing and session boundaries.",
    ),
    (
        "dfir_evidence",
        "Could the artifact be an unreliable copy? Verify custody, integrity and independent provenance.",
    ),
)

# Only fixed categorical descriptions may leave the room. No strings from
# page content, timestamps, hashes, entity identifiers or counts are forwarded.
SIGNALS = {
    "coverage": ("state", {"available", "missing", "stale"}),
    "alert": ("state", {"open", "resolved", "unknown"}),
    "activity": ("category", {"authentication", "process", "network", "file"}),
    "artifact": ("custody", {"unknown", "complete", "gap"}),
    "identity": ("authorized", {"yes", "no", "unknown"}),
    "cloud": ("authorized", {"yes", "no", "unknown"}),
    "response_check": ("passed", {"yes", "no", "unknown"}),
    "recovery": ("result", {"pass", "fail", "unknown"}),
    "exposure": ("reachable", {"yes", "no", "unknown"}),
    "forensic_artifact": ("integrity", {"match", "mismatch", "unknown"}),
}
SIGNAL_NAMES = {
    f"{kind} {field} {value}"
    for kind, (field, values) in SIGNALS.items()
    for value in values
} | {
    "detection matches expectation",
    "detection differs from expectation",
    "indicator matched",
    "indicator did not match",
    "no supported category",
}


def signals(sample, role):
    from gabriel.identity.specialist_analysis import ROLE_TYPES

    result = set()
    for fact in sample["facts"]:
        kind, data = fact["type"], fact["data"]
        if kind not in ROLE_TYPES[role]:
            continue
        if kind in SIGNALS:
            field, values = SIGNALS[kind]
            value = data.get(field)
            if value in values:
                result.add(f"{kind} {field} {value}")
        elif kind in ("detection", "detection_trial"):
            result.add(
                "detection matches expectation"
                if data["matched"] == data["expected_match"]
                else "detection differs from expectation"
            )
        elif kind == "intelligence":
            result.add(
                "indicator matched" if data["match"] else "indicator did not match"
            )
    return sorted(result)[:8] or ["no supported category"]


def transfer_returns(report, samples):
    """Commission a second opinion on a separately captured transfer decision.

    The measured check belongs to the room. No question or answer is
    attributed to a specialist until the independent model votes arrive.
    """
    views = {s["evidence"]: s for s in samples}
    for item in report.get("deliveries", ()):
        decision = item.get("authority")
        if (item.get("state") != "reported_delivery" or decision not in ("approved", "denied")
                or item.get("positions") or not item.get("operation_link")):
            continue
        sides = item["sides"]
        if any(len(sides.get(k, ())) != 1 for k in ("sender", "receiver", "approval")):
            continue
        refs = [sides[k][0] for k in ("sender", "receiver", "approval")]
        if len(set(refs)) != 3 or not set(refs) <= views.keys():
            continue
        sender, receiver, approval = (views[r] for r in refs)
        if sender["tab"] == receiver["tab"] or any(len(v.get("transfers", ())) != 1
                                                   for v in (sender, receiver, approval)):
            continue
        records = [v["transfers"][0] for v in (sender, receiver, approval)]
        if ([r["role"] for r in records] != ["sender","receiver","approval"]
                or [r["state"] for r in records] != ["sent","received",decision]
                or len({r["key"] for r in records}) != 1):
            continue
        yield dict(sender="threat_hunting", recipient="identity_access",
                   step=QUESTIONS["threat_hunting"][2], evidence=refs[:2],
                   returned=refs[2], checks=[DELIVERY_CHECKS[decision]],
                   transfer_review=decision, retained=True)


def valid_challenge(packet):
    if type(packet) is not dict or set(packet) != {
        "sender",
        "question",
        "signals",
        "checks",
    }:
        return False
    role, index = packet["sender"], packet["question"]
    if (
        type(role) is not str
        or role not in ROLES
        or type(index) is not int
        or index not in range(4)
    ):
        return False
    target = REVIEWERS[role][index]
    if target == "identity_access" and role == "threat_hunting" and index == 2:
        for decision in ("approved", "denied"):
            if packet["checks"] == [DELIVERY_CHECKS[decision]]:
                return packet["signals"] == ["matched transfer authorization " + decision]
    allowed_checks = CHECKS | {SKILL_INPUTS[target][0]}
    if target == "dfir_evidence":
        # Local custody review is a built-in check outside the skill catalog.
        allowed_checks = allowed_checks | {"audit_provenance"}
    return all(
        type(values) is list
        and 1 <= len(values) <= limit
        and all(type(v) is str and v in allowed for v in values)
        and len(set(values)) == len(values)
        for values, allowed, limit in (
            (packet["signals"], SIGNAL_NAMES, 8),
            (packet["checks"], allowed_checks, 4),
        )
    )


class Challenges:
    """Retain a review only while its original and returned citations survive."""

    def __init__(self, root):
        self.root = Path(root)
        self.pending = {}
        self.results = {}
        self.support = {}
        self.debates = {}

    @staticmethod
    def key(q):
        return (
            q["sender"],
            q["step"],
            tuple(q["evidence"]),
            q["returned"],
        )

    def submit(self, followups, samples):
        views = {s["evidence"]: s for s in samples}
        eligible = {
            self.key(q): q
            for q in followups
            if q.get("checks") and not q.get("challenge") and not q.get("inquiry")
        }
        for key, checks in list(self.support.items()):
            if key in eligible and checks.issubset(eligible[key]["checks"]):
                continue
            if key in self.pending:
                discard(self.pending.pop(key)[0])
            self.results.pop(key, None)
            self.debates.pop(key, None)
            del self.support[key]
        for key, q in eligible.items():
            if key in self.support:
                continue
            # The return is immutable. A later correlation may add a check
            # without withdrawing the original support for this question.
            self.support[key] = frozenset(q["checks"][:4])
            packet = dict(
                sender=q["sender"],
                question=QUESTIONS[q["sender"]].index(q["step"]),
                signals=(["matched transfer authorization " + q["transfer_review"]]
                         if q.get("transfer_review") else signals(views[q["returned"]], q["recipient"])),
                checks=q["checks"][:4],
            )
            if not valid_challenge(packet):
                self.results[key] = None
                continue
            path = self.root / (uuid4().hex + ".challenge")
            try:
                publish(path, packet)
                self.pending[key] = path, monotonic() + 120
            except OSError:
                self.results[key] = None

    def cancel(self):
        for path, _ in self.pending.values():
            discard(path)
        self.pending.clear()
        self.results.clear()
        self.support.clear()
        self.debates.clear()

    def collect(self, choices):
        for key, (path, deadline) in list(self.pending.items()):
            reply = path.with_suffix(".advice")
            try:
                if monotonic() >= deadline:
                    raise TimeoutError
                if not reply.exists():
                    continue
                choice = read(reply)
                if type(choice) is dict:
                    sender, step = key[:2]
                    recipient = REVIEWERS[sender][QUESTIONS[sender].index(step)]
                    peer = recipient if recipient != sender else next(
                        owner for owner, _ in CHALLENGES if owner != sender
                    )
                    if (set(choice) != {"first", "second", "choice", "peer"}
                            or choice["peer"] != peer
                            or any(type(choice[k]) is not int or choice[k] not in range(choices)
                                   for k in ("first","second","choice"))
                            or choice["choice"] not in (choice["first"],choice["second"])):
                        raise ValueError("Invalid challenge binding")
                    self.debates[key] = choice
                    choice = choice["choice"]
                if type(choice) is not int or choice not in range(choices):
                    raise ValueError
                self.results[key] = choice
            except (OSError, ValueError, RecursionError):
                self.results[key] = None
            discard(path)
            del self.pending[key]

    def decisions(self, followups):
        for q in followups:
            if q.get("challenge") or q.get("inquiry") or not q.get("checks"):
                continue
            key = self.key(q)
            record = self.debates.get(key)
            if record and self.support[key].issubset(q["checks"]):
                yield dict(record, sender=q["sender"], evidence=[*q["evidence"],q["returned"]])

    def snapshot(self, followups):
        self.collect(len(CHALLENGES))
        questions = []
        for q in followups:
            if not q.get("checks") or q.get("challenge") or q.get("inquiry"):
                continue
            key = self.key(q)
            if key not in self.support or not self.support[key].issubset(q["checks"]):
                continue
            choice = self.results.get(key)
            if choice is not None:
                role, step = CHALLENGES[choice]
                questions.append(
                    dict(
                        sender=q["sender"],
                        recipient=role,
                        step=step,
                        evidence=[*q["evidence"], q["returned"]],
                        challenge=True,
                    )
                )
        return questions
