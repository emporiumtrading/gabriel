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
            type(c) is str and (c in CHECKS or c == SKILL_INPUTS[role][0])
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

    def cancel(self):
        for path, _, _ in self.pending.values():
            discard(path)
        self.pending.clear()
        self.results.clear()
        self.bindings.clear()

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
            if not valid(packet):
                continue
            refs = list(
                dict.fromkeys(ref for c in checks for ref in by_name[c]["evidence"])
            )
            yield role, (packet, refs)

    def matching(self, report):
        """A previously answered question survives only with identical inputs."""
        self.snapshot()
        return {
            role: self.results[role]
            for role, binding in self.inputs(report)
            if self.bindings.get(role) == binding
            and self.results.get(role, {}).get("state") == "ready"
        }

    def submit(self, report):
        ready = self.matching(report)
        self.cancel()
        for role, (packet, refs) in self.inputs(report):
            self.bindings[role] = packet, refs
            if role in ready:
                self.results[role] = ready[role]
                continue
            path = self.root / (uuid4().hex + ".specialist")
            try:
                publish(path, packet)
                self.pending[role] = path, refs, monotonic() + 120
            except OSError:
                self.results[role] = dict(state="unavailable")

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
                self.results[role] = dict(
                    state="ready", step=options(role)[index], evidence=refs
                )
            except (OSError, ValueError, RecursionError):
                self.results[role] = dict(state="unavailable")
            discard(path)
            del self.pending[role]
        return dict(pending=len(self.pending), results=dict(self.results))
