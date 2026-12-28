"""Case-local specialist workers. Trained ranking never grants a tool or a finding."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from functools import lru_cache
from math import log, sqrt
import re

from gabriel.identity import (
    evidence_ranking,
    skill_catalog,
    specialist_analysis as rules,
)
from gabriel.identity.specialist_contracts import ROLES

# Generic operational vocabulary for the supervisor and each specialist.
FIELD_LESSONS = {
    "correlate_malware_alerts": "Link antivirus notifications across workstations only with matching sample or incident evidence.",
    "cluster_reported_adversary_infrastructure": "Group related infrastructure by common hosting provider, registration and operational period.",
    "monitor_endpoint_heartbeat_anomalies": "Track laptop and workstation agent check-ins against expected heartbeat cadence. Flag late reports.",
    "verify_cloud_audit_logging_coverage": "Reconcile received cloud subscription audit events with expected accounts and regions.",
    "correlate_attack_chain_alerts": "Link alerts across phases of a suspected intrusion only where shared evidence supports the chain.",
    "review_alert_suppression_effectiveness": "Review muted alert exceptions, hidden notifications and expired suppression windows.",
    "identify_initial_access_vector": "Isolate the earliest defensible entry point and document alternative access routes.",
    "estimate_attacker_dwell_time": "Bound the interval from first observed activity to detection or discovery. Document observation gaps.",
    "analyze_ip_infrastructure_relationships": "Inspect address allocation and shared IP hosting relationships.",
    "assess_geopolitical_threat_context": "Separate regional political reporting from operational evidence and actor attribution.",
    "detect_unusual_process_parentage": "Compare process launcher relationships with normal execution patterns and anomalous parent behavior.",
    "discover_shadow_it": "Flag unapproved SaaS apps, personal file sharing and employee sync services outside inventory.",
    "coordinate_memory_dump_analysis": "Determine custody restrictions and forensic authorization for volatile memory dump review.",
    "review_container_forensic_collection": "Inventory collected runtime state, container layers and ephemeral forensic artifacts.",
    "evaluate_correlation_rule": "Test multi-event logic with reversed order, missing events and boundary conditions.",
    "review_detection_engine_drift": "Compare identical fixtures across detection engine releases and record differing outputs.",
    "review_vulnerability_recurrence": "Distinguish reopened findings after patching from new vulnerabilities on the same asset.",
    "review_mfa_coverage_bypass": "Inventory exemptions allowing single factor sign-in without a second authentication challenge.",
    "review_joiner_mover_leaver_access": "Compare retained entitlements against transfers between departments, hires and staff departures.",
    "analyze_sbom": "Locate direct libraries and transitive dependencies in a software bill of materials.",
    "review_cloud_audit_coverage": "Verify control plane audit settings for project coverage and administrative trail configuration.",
    "recommend_network_segmentation": "Assess whether separating network zones would limit reachability while preserving critical flows.",
    "validate_response_authorization": "Confirm approver authority, action scope and expiry of incident response approvals.",
    "revalidate_identity_after_compromise": "Recheck recovered accounts and identity assurance after compromise before restoring access.",
    "improve_threat_hunting_playbook": "Translate hunt lessons into repeatable playbook revisions and future validation criteria.",
    "review_memory_analysis_coverage": "Identify omitted memory regions and pages outside analysis scope.",
    "review_malware_benign_lookalikes": "Compare suspicious software behavior with legitimate utilities, installers and false alarms.",
    "detect_event_timestamp_drift": "Check clock skew, early or late timestamps and daylight saving offsets.",
    "analyze_alert_fatigue": "Measure page volume per shift and repeated warnings as sources of analyst workload.",
    "review_process_parentage": "Trace child processes to the recorded parent and launcher. Check for recycled process identifiers.",
    "review_intelligence_lifecycle": "Check expiry and last sighting dates before using stale threat feed entries. Track withdrawn indicators.",
    "detect_unauthorized_scheduled_tasks": "Verify recurring scheduler entries against approved job schedules.",
    "analyze_email_headers": "Read mail relay hops, sender alignment and message authentication results from delivery headers.",
    "analyze_false_negatives": "Check missed positives where expected alerts did not fire on labelled malicious samples.",
    "review_end_of_support": "Compare installed product versions with vendor retirement dates and eligibility for security updates.",
    "analyze_oauth_application_permissions": "Compare delegated application scopes and user consent with necessary access. Verify publisher identity.",
    "verify_image_provenance": "Match container image signatures, registry digests and build attestations to the trusted publisher.",
    "review_response_rollback": "Confirm a safe reversal plan, rollback criteria and an accountable owner if containment causes disruption.",
    "assess_backup_immutability": "Verify snapshot retention locks prevent operators erasing backup copies.",
    "review_malware_tool_provenance": "Verify scanner build, tool version and analysis engine origin before trusting a malware verdict.",
}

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
        for example in (name, row["name"], LESSONS.get(name), FIELD_LESSONS.get(name)):
            if example:
                groups[role].append((name, example))
                lead.append((role, example))
    return Ranker(lead), {role: Ranker(rows) for role, rows in groups.items()}


class Specialist:
    def __init__(self, role):
        self.role = role
        self.model = train()[1][role]
        self.runs = []
        self.question = ""
        self.entities = {}
        self.conflicts = set()

    def investigate(self, doc, source):
        from gabriel.identity.local_investigation import local_skill, additional_skills

        role = self.role
        if not doc["facts"]:
            return self.abstain(doc, "no_input")
        result = rules.analyze(role, doc, source)
        # A receipt with multiple subjects cannot bind a particular check
        # to one of them without row-level evidence. Only unambiguous receipts
        # may drive a cross-source request.
        subjects = {}
        for fact in doc["facts"]:
            if fact["type"] in rules.ROLE_TYPES[role]:
                subjects.setdefault(fact["evidence_id"], set()).add(fact["entity_id"])
        for ref, ids in subjects.items():
            if len(ids) == 1 and None not in ids:
                self.entities.setdefault(next(iter(ids)), set()).add(ref)
        self.conflicts = {
            ref.split("/")[-1]
            for note in result["contradictions"]
            for ref in note["references"]
        }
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
            role,
            doc,
            rank=lambda names: evidence_ranking.rank(
                "skills", facts, self.model.rank(self.question, names)
            ),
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
            concerns=[
                dict(
                    statement=note["statement"],
                    evidence=[ref.split("/")[-1] for ref in note["references"]],
                )
                for note in result["hypotheses"]
                if result["urgency"] == "urgent_review"
            ],
        )

    def abstain(self, doc, reason):
        from gabriel.identity.local_investigation import local_skill

        primary = local_skill(self.role, dict(doc, facts=[]))
        if reason == "unavailable":
            primary["status"] = "worker_unavailable"
        self.runs = []
        return dict(
            skill=primary,
            additional_skills=[],
            state="abstained",
            confidence="unqualified",
            evidence=[],
            finding="Worker unavailable. Review incomplete."
            if reason == "unavailable"
            else "Waiting for relevant typed facts.",
            challenge=rules.ALTERNATIVES[self.role],
            priority="visibility_gap",
        )

    def ask(self, peers, lead, prompt):
        refs = {ref for run in self.runs if run["executed"] for ref in run["evidence"]}
        if not refs:
            return None
        query = prompt + " " + self.question
        recipients = lead.rank(query, [r for r in peers if r != self.role])
        # First seek a different source for the same entity, then a shared-source second reading.
        for peer in recipients:
            other = peers[peer]
            for entity, original in self.entities.items():
                source_refs = original & refs
                candidates = other.entities.get(entity, set()) - refs
                if source_refs and candidates:
                    answer = other.respond(query, candidates)
                    if answer:
                        return dict(
                            recipient=peer,
                            basis="shared_entity",
                            request_refs=sorted(source_refs),
                            **answer
                        )
        for peer in recipients:
            answer = peers[peer].respond(query, refs)
            if answer:
                return dict(recipient=peer, basis="shared_source", **answer)
        return None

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
            disputed=bool(
                self.conflicts.intersection(supported[name]["evidence"], refs)
            ),
        )


def _dispatch(role, doc, source):
    # Never send unrelated case facts to a worker. Coverage is shared context.
    eligible = rules.ROLE_TYPES[role] | {"coverage"}
    local = [f for f in doc["facts"] if f["type"] in eligible]
    for attempt in range(2):
        worker = Specialist(role)
        try:
            result = worker.investigate(dict(doc, facts=deepcopy(local)), source)
            return worker, result
        except (TimeoutError, ConnectionError):
            if attempt:
                worker = Specialist(role)
                return worker, worker.abstain(doc, "unavailable")


def coordinate_team(sequence, doc, source):
    rules.validate_document(doc, doc["case_id"])
    if len(sequence) != len(ROLES) or set(sequence) != set(ROLES):
        raise ValueError("Invalid specialist roster")
    train()
    workers, roles = {}, {}
    # Independent local jobs, joined deterministically before any peer exchange.
    with ThreadPoolExecutor(
        max_workers=4, thread_name_prefix="gabriel-specialist"
    ) as pool:
        futures = {r: pool.submit(_dispatch, r, doc, source) for r in sequence}
        for role, job in futures.items():
            workers[role], roles[role] = job.result()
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
    for role, worker in workers.items():
        reply = worker.ask(workers, lead, roles[role]["challenge"])
        if reply:
            roles[role]["peer_review"] = reply
    return roles
