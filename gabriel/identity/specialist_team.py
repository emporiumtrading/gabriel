"""Case-local specialist workers. Trained ranking never grants a tool or a finding."""
from collections import Counter
from functools import lru_cache
from math import log, sqrt
import re

from gabriel.identity import skill_catalog, specialist_analysis as rules
from gabriel.identity.specialist_contracts import ROLES

# Curated, generic defensive lessons. No customer records or evaluation cases.
LESSONS = {
    "identify_duplicate_events": "Deduplicate copies from multiple collectors or forwarders using event identifiers. Repeated ingestion inflates counts.",
    "recognize_known_good_activity": "Compare alerts with sanctioned jobs, scheduled maintenance windows and expected operations. Verify the change record.",
    "assess_third_party_access_impact": "Trace vendor and contractor access from external partners to internal assets. Document the reachable scope.",
    "assess_ioc_reputation": "Corroborate indicator reputation using independent feeds, source reliability and recency. Check whether reports are trustworthy.",
    "investigate_service_creation": "Compare newly created service names with authorized installation records. Distinguish upgrades from unexpected registration.",
    "examine_file_metadata": "Record owner, size and modification times for files. Document the time zone and custody trail.",
    "validate_eql_subset": "Check EQL expressions for parser support. Reject unsupported syntax and fields without running a query.",
    "review_vulnerability_sla": "Compare remediation deadlines and overdue exceptions to the vulnerability severity and asset priority.",
    "analyze_exploitability_context": "Verify prerequisites, affected versions, component configuration and applicability of the reported issue.",
    "analyze_service_account_security": "Review interactive usage of nonhuman identities, service account owners and permitted login types.",
    "identify_container_escape_risk": "Assess separation between workload and host namespaces. Identify privileged containers and exposed host mounts.",
    "analyze_response_dependencies": "Assess business service dependencies before recommending containment of an endpoint. Flag service outage risks.",
    "verify_system_restoration": "Compare a restored system with known working configurations and user acceptance checks.",
    "review_memory_artifact_scope": "Inventory volatile memory collections by host. Report missing devices and acquisition gaps.",
    "reconstruct_reported_remote_paths": "Distinguish source, observer and destination. Check remote session hops against authenticated session records.",
    "review_incident_evidence_gaps": "Inventory absent incident data by asset, user and time interval. Distinguish missing records from negative findings.",
    "evaluate_behavioral_rule": "Test rule logic against a normal behavior baseline and an anomalous sequence, preserving contradictory results.",
    "review_detection_fixture_divergence": "Compare expected detections with actual engine output across replay tests. Isolate inconsistent results.",
    "review_false_positive_fixtures": "Measure noise and false alarms on benign validation samples, including administrative maintenance.",
    "review_detection_thresholds": "Calibrate count cutoffs and time windows using labeled detection results without changing production rules.",
    "prioritize_detection_gaps": "Rank missing detections using known behaviors, usable telemetry and regression outcomes.",
    "review_gcp_security_posture": "Evaluate Google Cloud projects and service account configuration against policy.",
    "review_cloud_rbac_grants": "Compare cloud role assignments and inherited permissions with effective access.",
    "review_cloud_audit_coverage": "Check provider audit logs for disabled regions, event omissions and retention limits.",
    "review_artifact_source_gaps": "Record missing sample provenance and capture context before accepting malware analysis claims.",
    "verify_log_source_integrity": "Check collector continuity, missing records and tamper evidence before relying on the stream.",
    "deduplicate_alert_clusters": "Group repeated notifications and mirrored duplicates before counting distinct incidents.",
    "reconstruct_attack_chain": "Order activity by timestamp and test competing sequences. Separate chronology from causation.",
    "enrich_attack_techniques": "Compare reported behaviors with technique mappings without assuming attribution.",
    "detect_living_off_land_activity": "Review native utilities and signed binaries against legitimate administration.",
    "analyze_windows_event_artifacts": "Validate Windows channel identifiers and provider records against original event metadata.",
    "map_attack_coverage": "Identify blind spots in rule coverage and missing telemetry before asserting protection.",
    "interpret_cvss_risk": "Interpret severity vectors alongside asset exposure and compensating controls.",
    "review_active_directory_posture": "Review domain controller policy and directory trust boundaries for privilege changes.",
    "review_aws_security_posture": "Check AWS account configuration, IAM roles and bucket permissions against approved policy.",
    "plan_incident_response": "Prepare containment options, approval boundaries and rollback conditions before intervention.",
    "assess_disaster_recovery_readiness": "Test restoration objectives, service continuity and dependencies before declaring readiness.",
    "review_malware_memory_artifacts": "Compare reported sample hashes and volatile capture metadata without executing artifacts.",
}


def words(text):
    tokens = set(re.findall(r"[a-z0-9]+", text.lower())) - set(
        "the a by for of an is to and in on or with before review check analyze investigate detect identify assess validate".split()
    )
    return {t[:5] if len(t) > 5 else t for t in tokens}


class Ranker:
    """Keep each skill as a separate example so rare specialties survive delegation."""

    def __init__(self, examples):
        frequency = Counter()
        self.groups = {}
        for label, text in examples:
            tokens = words(text)
            self.groups.setdefault(label, []).append(tokens)
            frequency.update(tokens)
        self.weights = {
            t: log((len(examples) + 1) / (n + 1)) ** 2 for t, n in frequency.items()
        }
        self.lengths = {
            label: [
                sqrt(sum(self.weights[t] for t in sorted(tokens))) or 1
                for tokens in docs
            ]
            for label, docs in self.groups.items()
        }

    def rank(self, text, options):
        query = words(text)

        def score(label):
            return max(
                (
                    sum(self.weights[t] for t in sorted(doc & query)) / size
                    for doc, size in zip(
                        self.groups.get(label, ()), self.lengths.get(label, ())
                    )
                ),
                default=0,
            )

        return sorted(options, key=score, reverse=True)

    def predict(self, text, options):
        # Reversing breaks ties differently. Ties and empty evidence abstain.
        if len(options) < 2:
            return None
        first = self.rank(text, options)[0]
        return first if first == self.rank(text, reversed(options))[0] else None


@lru_cache(maxsize=1)
def train():
    groups = {role: [] for role in ROLES}
    lead = []
    for row in skill_catalog.load()["skills"]:
        role = row["owner_specialist"]
        name = row["accepted_implementation"].split(":")[-1]
        for example in (name, row["name"], LESSONS.get(name)):
            if example:
                groups[role].append((name, example))
                lead.append((role, example))
    return Ranker(lead), {role: Ranker(rows) for role, rows in groups.items()}


class Specialist:
    def __init__(self, role):
        self.role = role
        self.model = train()[1][role]
        self.runs = []

    def investigate(self, doc, source):
        from gabriel.identity.local_investigation import local_skill, additional_skills

        role = self.role
        result = rules.analyze(role, doc, source)
        facts = [f for f in doc["facts"] if f["type"] in rules.ROLE_TYPES[role]]
        notes = (
            result["contradictions"] or result["hypotheses"] or result["observations"]
        )
        refs = list(dict.fromkeys(f["evidence_id"] for f in facts))
        if refs and notes:
            cited = {ref.split("/")[-1] for ref in notes[0]["references"]}
            refs = [ref for ref in refs if ref in cited] or refs
        primary = local_skill(role, doc)
        # Only locally authored summaries and schema names enter the ranker.
        self.question = " ".join(
            [f["type"] for f in facts] + [n["statement"] for n in notes]
        )
        extra = additional_skills(
            role, doc, rank=lambda names: self.model.rank(self.question, names)
        )
        self.runs = [primary, *extra]
        return dict(
            skill=primary,
            additional_skills=extra,
            state=result["incident_assessment"],
            confidence=result["confidence"],
            evidence=refs,
            finding=notes[0]["statement"]
            if refs and notes
            else "Waiting for relevant typed facts.",
            challenge=result["alternatives"][0]["statement"],
            priority=result["urgency"],
        )

    def respond(self, question, refs):
        supported = {
            run["name"]: run
            for run in self.runs
            if run["executed"] and set(run["evidence"]) & refs
        }
        if not supported:
            return None
        name = self.model.rank(question, sorted(supported))[0]
        return dict(
            skill=name,
            evidence=[ref for ref in supported[name]["evidence"] if ref in refs],
            status=supported[name]["status"],
        )


def coordinate_team(sequence, doc, source):
    workers = {role: Specialist(role) for role in sequence}
    roles = {role: worker.investigate(doc, source) for role, worker in workers.items()}
    return peer_reviews(roles, workers)


def peer_reviews(roles, workers=None):
    lead, _ = train()
    if workers is None:
        # Aggregate and follow-up checks arrive after initial browser interpretation.
        workers = {role: Specialist(role) for role in roles}
        for role, item in roles.items():
            item.pop("peer_review", None)
            workers[role].runs = [item["skill"], *item["additional_skills"]]
            workers[role].question = " ".join(
                run["name"] for run in workers[role].runs if run["executed"]
            )
    # Ask another worker to check the same source. Source overlap is not an entity match.
    for role, worker in workers.items():
        refs = {
            ref for run in worker.runs if run["executed"] for ref in run["evidence"]
        }
        if not refs:
            continue
        query = roles[role]["challenge"] + " " + worker.question
        recipients = [peer for peer in workers if peer != role]
        for peer in lead.rank(query, recipients):
            answer = workers[peer].respond(query, refs)
            if answer:
                roles[role]["peer_review"] = dict(recipient=peer, **answer)
                break
    return roles
