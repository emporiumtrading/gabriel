"""Session-only Workbench advice. Model output cannot change an investigation."""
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

    def cancel(self):
        for path, _, _ in self.pending.values():
            discard(path)
        self.pending.clear()
        self.results.clear()

    def submit(self, report):
        from gabriel.identity.catalog_skills import SKILLS

        self.cancel()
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
