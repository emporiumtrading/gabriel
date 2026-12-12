"""Evidence-bounded reviews for supplied forensic-artifact assertions."""

from __future__ import annotations

from collections import Counter, defaultdict


VERSION = "gabriel-dfir-artifact-catalog-v1"
MAX_FINDINGS = 4
YES_NO = {"yes", "no", "unknown"}
ARTIFACT_KINDS = {
    "windows_event", "linux_system", "macos_system", "browser_history",
    "email_header", "file_metadata", "deleted_file", "memory_dump",
    "disk_image", "malware", "registry", "prefetch", "amcache_shimcache",
    "powershell_history", "authentication", "cloud_audit", "container",
    "forensic_timeline", "legal_hold",
}

SKILL_KINDS = {
    "analyze_windows_event_artifacts": "windows_event",
    "analyze_linux_system_artifacts": "linux_system",
    "analyze_macos_forensic_artifacts": "macos_system",
    "examine_browser_history_artifacts": "browser_history",
    "analyze_email_headers": "email_header",
    "examine_file_metadata": "file_metadata",
    "assess_deleted_file_recovery": "deleted_file",
    "coordinate_memory_dump_analysis": "memory_dump",
    "verify_disk_image_integrity": "disk_image",
    "examine_malware_artifacts": "malware",
    "examine_registry_artifacts": "registry",
    "analyze_prefetch_execution_artifacts": "prefetch",
    "analyze_amcache_shimcache": "amcache_shimcache",
    "examine_powershell_history": "powershell_history",
    "reconstruct_authentication_artifacts": "authentication",
    "analyze_cloud_audit_trails": "cloud_audit",
    "review_container_forensic_collection": "container",
    "cross_validate_forensic_timeline": "forensic_timeline",
    "track_legal_hold_preservation": "legal_hold",
}
SKILLS = {name: "dfir_evidence" for name in SKILL_KINDS}
SKILLS["review_reported_malware_indicators"] = "malware_memory_exploit"
SKILLS["review_binary_analysis_coverage"] = "malware_memory_exploit"
CANDIDATE_FACT_TYPES = {
    "review_memory_analysis_coverage": "memory_analysis_coverage",
    "review_malware_timeline_assertions": "forensic_timeline_assertion",
    "review_memory_timeline_assertions": "forensic_timeline_assertion",
    "review_malware_tool_provenance": "forensic_tool_provenance",
    "review_memory_tool_provenance": "forensic_tool_provenance",
    "review_reported_persistence_indicators": "reported_persistence_indicator",
    "review_reported_injection_indicators": "reported_injection_indicator",
    "review_exploit_claim_provenance": "exploit_claim_assertion",
    "review_malware_benign_lookalikes": "artifact_lookalike_assertion",
    "review_memory_benign_lookalikes": "artifact_lookalike_assertion",
    "review_artifact_source_gaps": "artifact_source_gap",
    "review_artifact_review_reconciliation": "artifact_review_reconciliation"
}
SKILLS.update({name: "malware_memory_exploit" for name in CANDIDATE_FACT_TYPES})
SCHEMAS = {
    "forensic_artifact": {
        "analysis": frozenset(SKILL_KINDS),
        "artifact_digest": "digest",
        "artifact_kind": ARTIFACT_KINDS,
        "state": {"present", "absent", "partial", "unknown"},
        "integrity": {"match", "mismatch", "unknown"},
        "custody": {"complete", "gap", "unknown"},
        "record_count": "zero_to_billion",
        "clock_state": {"verified", "unverified", "conflicting", "unknown"},
        "authorized": YES_NO,
    },
    "malware_indicator_assertion": {
        "indicator_kind": {"sha256", "domain", "ipv4", "ipv6", "url", "file_path", "mutex", "registry_key"},
        "indicator_digest": "digest",
        "match_state": {"matched", "not_matched", "unknown"},
        "validity": {"current", "expired", "unknown"},
        "source_digest": "digest",
    },
    "binary_analysis_coverage": {
        "artifact_digest": "digest",
        "analysis_stage": {"static_triage", "format_metadata", "signature_review", "strings_review", "dependency_review", "behavioral_review"},
        "stage_state": {"complete", "partial", "missing", "unknown"},
        "tool_run_digest": "digest",
        "limitation": {"none_reported", "access_denied", "unsupported_format", "resource_limit", "tool_error", "unknown"},
    },
}
ROLE_TYPES = {
    "dfir_evidence": {"forensic_artifact"},
    "malware_memory_exploit": {"malware_indicator_assertion", "binary_analysis_coverage"},
}
SCHEMAS.update({
    "memory_analysis_coverage": {
        "artifact_digest": "digest",
        "analysis_stage": {"memory_mapping", "process_review", "module_review", "injection_review", "credential_artifact_review", "timeline_review"},
        "stage_state": {"complete", "partial", "missing", "unknown"},
        "tool_run_digest": "digest",
        "limitation": {"none_reported", "access_denied", "unsupported_format", "resource_limit", "tool_error", "unknown"},
    },
    "forensic_timeline_assertion": {
        "artifact_kind": {"malware", "memory_dump"},
        "event_digest": "digest",
        "related_event_digest": "digest",
        "relation": {"before", "after", "concurrent", "unknown"},
        "clock_state": {"verified", "unverified", "conflicting", "unknown"},
        "source_digest": "digest",
    },
    "forensic_tool_provenance": {
        "artifact_kind": {"malware", "memory_dump"},
        "tool_digest": "digest",
        "version_digest": "digest",
        "input_digest": "digest",
        "output_digest": "digest",
        "signature_state": {"valid", "invalid", "unknown"},
        "version_state": {"pinned", "unpinned", "unknown"},
    },
    "reported_persistence_indicator": {
        "indicator_digest": "digest",
        "mechanism": {"registry_run_key", "service", "scheduled_task", "launch_agent", "startup_folder", "cron", "systemd_service", "unknown"},
        "state": {"present", "absent", "partial", "unknown"},
        "authorized": YES_NO,
        "source_digest": "digest",
    },
    "reported_injection_indicator": {
        "indicator_digest": "digest",
        "technique": {"process_hollowing", "remote_thread", "shared_section", "dynamic_library_injection", "unknown"},
        "state": {"present", "absent", "partial", "unknown"},
        "authorized": YES_NO,
        "source_digest": "digest",
    },
    "exploit_claim_assertion": {
        "claim_digest": "digest",
        "claim_kind": {"vulnerability_exploit", "proof_of_concept", "impact_claim", "unknown"},
        "source_digest": "digest",
        "authorized": YES_NO,
        "reported_status": {"asserted", "disputed", "unknown"},
        "reproduction_state": {"not_attempted", "reported_only", "unknown"},
    },
    "artifact_lookalike_assertion": {
        "artifact_kind": {"malware", "memory_dump"},
        "indicator_digest": "digest",
        "candidate_class": {"administration_tool", "security_tool", "developer_tool", "operating_system_behavior", "authorized_test", "unknown"},
        "context_digest": "digest",
        "disposition": {"unreviewed", "supports_benign", "contradicts_benign", "unknown"},
    },
    "artifact_source_gap": {
        "expected_artifact_kind": ARTIFACT_KINDS,
        "availability": {"available", "stale", "missing", "partial", "unknown"},
        "gap_reason": {"none_reported", "collection_failure", "scope_exclusion", "unsupported_format", "unknown"},
        "source_digest": "digest",
    },
    "artifact_review_reconciliation": {
        "left_assertion_digest": "digest",
        "right_assertion_digest": "digest",
        "dimension": {"state", "integrity", "custody", "match", "provenance", "clock", "scope"},
        "agreement": {"agrees", "conflicts", "unknown"},
        "reviewer_disposition": {"unreviewed", "accepted", "declined", "unknown"},
    },
})
ROLE_TYPES["malware_memory_exploit"].update(set(CANDIDATE_FACT_TYPES.values()))



def validate_fact(fact):
    from gabriel.identity.specialist_analysis import require
    if fact["type"] in {"malware_indicator_assertion", "binary_analysis_coverage", *CANDIDATE_FACT_TYPES.values()}:
        require(fact["entity_id"] is not None, "malware_indicator_entity_alias_required")
        return
    require(fact["entity_id"] is not None, "forensic_artifact_entity_alias_required")
    data = fact["data"]
    require(data["artifact_kind"] == SKILL_KINDS[data["analysis"]], "forensic_artifact_kind_mismatch")


def _rows(name, document):
    return [(fact, f"o{index}") for index, fact in enumerate(document["facts"], 1)
            if fact["type"] == "forensic_artifact" and fact["data"]["analysis"] == name]



def _evaluate_candidate_assertions(name, document):
    """Summarize typed forensic review assertions without treating them as source truth."""
    fact_type = CANDIDATE_FACT_TYPES[name]
    expected_kind = {
        "review_malware_timeline_assertions": "malware",
        "review_memory_timeline_assertions": "memory_dump",
        "review_malware_tool_provenance": "malware",
        "review_memory_tool_provenance": "memory_dump",
        "review_malware_benign_lookalikes": "malware",
        "review_memory_benign_lookalikes": "memory_dump",
    }.get(name)
    rows = [(fact, f"o{index}") for index, fact in enumerate(document["facts"], 1)
            if fact["type"] == fact_type and
            (expected_kind is None or fact["data"]["artifact_kind"] == expected_kind)]
    for fact, _ in rows:
        validate_fact(fact)
    grouped = defaultdict(list)
    for fact, ref in rows:
        data = fact["data"]
        if fact_type in {"memory_analysis_coverage"}:
            key = (fact["entity_id"], data["artifact_digest"], data["analysis_stage"])
        elif fact_type == "forensic_timeline_assertion":
            key = (fact["entity_id"], data["artifact_kind"], data["event_digest"], data["related_event_digest"])
        elif fact_type == "forensic_tool_provenance":
            key = (fact["entity_id"], data["artifact_kind"], data["tool_digest"], data["version_digest"], data["input_digest"])
        elif fact_type in {"reported_persistence_indicator", "reported_injection_indicator"}:
            key = (fact["entity_id"], data["indicator_digest"])
        elif fact_type == "exploit_claim_assertion":
            key = (fact["entity_id"], data["claim_digest"])
        elif fact_type == "artifact_lookalike_assertion":
            key = (fact["entity_id"], data["artifact_kind"], data["indicator_digest"])
        elif fact_type == "artifact_source_gap":
            key = (fact["entity_id"], data["expected_artifact_kind"])
        else:
            key = (fact["entity_id"], tuple(sorted((data["left_assertion_digest"], data["right_assertion_digest"]))))
        grouped[key].append((fact, ref))

    findings = []
    for reports in grouped.values():
        ds = [fact["data"] for fact, _ in reports]
        if fact_type in {"memory_analysis_coverage"}:
            states = {d["stage_state"] for d in ds}
            limits = {d["limitation"] for d in ds}
            status = ("conflicting_stage_assertions" if len(states) > 1 else
                      "stage_or_limitation_unknown" if "unknown" in states or "unknown" in limits else
                      "reported_stage_partial" if "partial" in states else
                      "reported_stage_missing" if "missing" in states else
                      "reported_stage_limited" if any(x != "none_reported" for x in limits) else
                      "reported_stage_complete_unverified")
        elif fact_type == "forensic_timeline_assertion":
            relations = {d["relation"] for d in ds}
            clocks = {d["clock_state"] for d in ds}
            status = ("conflicting_timeline_relations" if "before" in relations and "after" in relations else
                      "conflicting_clock_assertions" if "conflicting" in clocks else
                      "timeline_order_unknown" if "unknown" in relations or clocks & {"unknown", "unverified"} else
                      "reported_timeline_relation_unverified")
        elif fact_type == "forensic_tool_provenance":
            signatures = {d["signature_state"] for d in ds}
            versions = {d["version_state"] for d in ds}
            status = ("conflicting_tool_signature_assertions" if "valid" in signatures and "invalid" in signatures else
                      "reported_tool_signature_invalid" if "invalid" in signatures else
                      "tool_provenance_unknown" if "unknown" in signatures or "unknown" in versions else
                      "tool_version_not_pinned" if "unpinned" in versions else
                      "reported_tool_provenance_unverified")
        elif fact_type in {"reported_persistence_indicator", "reported_injection_indicator"}:
            states = {d["state"] for d in ds}
            auth = {d["authorized"] for d in ds}
            status = ("conflicting_indicator_assertions" if "present" in states and "absent" in states else
                      "reported_indicator_authority_denied" if "no" in auth else
                      "reported_indicator_context_unknown" if "unknown" in auth or "unknown" in states else
                      "reported_indicator_partial" if "partial" in states else
                      "reported_indicator_unverified")
        elif fact_type == "exploit_claim_assertion":
            states = {d["reported_status"] for d in ds}
            auth = {d["authorized"] for d in ds}
            repro = {d["reproduction_state"] for d in ds}
            status = ("conflicting_exploit_claim_assertions" if "asserted" in states and "disputed" in states else
                      "reported_exploit_claim_authority_denied" if "no" in auth else
                      "exploit_claim_context_unknown" if "unknown" in auth or "unknown" in states else
                      "reported_claim_not_reproduced" if "reported_only" in repro else
                      "exploit_claim_provenance_unverified")
        elif fact_type == "artifact_lookalike_assertion":
            dispositions = {d["disposition"] for d in ds}
            status = ("candidate_benign_explanation_unverified" if "supports_benign" in dispositions else
                      "benign_hypothesis_contradicted_or_conflicting" if "contradicts_benign" in dispositions else
                      "lookalike_disposition_unknown")
        elif fact_type == "artifact_source_gap":
            availability = {d["availability"] for d in ds}
            status = ("conflicting_source_availability_assertions" if len(availability) > 1 else
                      "source_availability_unknown" if "unknown" in availability else
                      "reported_source_missing" if "missing" in availability else
                      "reported_source_stale" if "stale" in availability else
                      "reported_source_partial" if "partial" in availability else
                      "reported_source_available_unverified")
        else:
            agreements = {d["agreement"] for d in ds}
            decisions = {d["reviewer_disposition"] for d in ds}
            status = ("reported_assertions_conflict_unresolved" if "conflicts" in agreements else
                      "reconciliation_unresolved" if "unknown" in agreements or "unreviewed" in decisions or "unknown" in decisions else
                      "reviewer_declined_reconciliation" if "declined" in decisions else
                      "reported_agreement_unverified")
        findings.append({"status": status, "references": [ref for _, ref in reports[:3]]})
    findings.sort(key=lambda row: (row["status"].endswith("_unverified"), row["references"]))
    counts = Counter(row["status"] for row in findings)
    return {
        "version": f"{name}-review-v1",
        "skill": name,
        "role": "malware_memory_exploit",
        "status": "review_required" if rows else "no_applicable_role_facts",
        "supplied_fact_count": len(rows),
        "reported_group_count": len(grouped),
        "status_counts": dict(sorted(counts.items())),
        "findings": findings[:MAX_FINDINGS],
        "omitted_finding_count": max(0, len(findings) - MAX_FINDINGS),
        "source_authenticity": "unverified",
        "assertion_semantics": "unverified",
        "artifact_bytes_inspected": False,
        "tool_identity_verified": False,
        "coverage_verified": False,
        "incident_status": "unknown",
        "false_positive_verdict": False,
        "exploit_reproduced": False,
        "confidence": "unqualified",
        "external_actions_authorized": False,
        "external_action_performed": False,
        "model_used": False,
        "requires_analyst_review": True,
    }


def evaluate(name, document, *, verified_refs=None):
    from gabriel.identity.specialist_analysis import validate_document
    if name not in SKILLS:
        raise ValueError("unknown_dfir_artifact_skill")
    validate_document(document, document.get("case_id") if type(document) is dict else None)
    if name == "review_binary_analysis_coverage":
        rows = [(fact, f"o{index}") for index, fact in enumerate(document["facts"], 1)
                if fact["type"] == "binary_analysis_coverage"]
        for fact, _ in rows:
            validate_fact(fact)
        grouped = defaultdict(list)
        for fact, ref in rows:
            data = fact["data"]
            grouped[(fact["entity_id"], data["artifact_digest"], data["analysis_stage"])].append((fact, ref))
        findings = []
        for reports in grouped.values():
            states = {fact["data"]["stage_state"] for fact, _ in reports}
            limits = {fact["data"]["limitation"] for fact, _ in reports}
            if len(states) > 1:
                status = "conflicting_stage_assertions"
            elif "unknown" in states or "unknown" in limits:
                status = "stage_or_limitation_unknown"
            elif "partial" in states:
                status = "reported_stage_partial"
            elif "missing" in states:
                status = "reported_stage_missing"
            elif any(value not in {"none_reported"} for value in limits):
                status = "reported_stage_limited"
            else:
                status = "reported_stage_complete_unverified"
            findings.append({"status": status, "references": [ref for _, ref in reports[:3]]})
        findings.sort(key=lambda row: (row["status"] == "reported_stage_complete_unverified", row["references"]))
        counts = Counter(row["status"] for row in findings)
        return {
            "version": "binary-analysis-coverage-review-v1",
            "skill": name,
            "role": "malware_memory_exploit",
            "status": "review_required" if rows else "no_binary_analysis_coverage_assertions",
            "supplied_fact_count": len(rows),
            "reported_artifact_stage_count": len(grouped),
            "status_counts": dict(sorted(counts.items())),
            "findings": findings[:MAX_FINDINGS],
            "omitted_finding_count": max(0, len(findings) - MAX_FINDINGS),
            "coverage_verified": False,
            "binary_bytes_inspected": False,
            "tool_identity_verified": False,
            "confidence": "unqualified",
            "external_actions_authorized": False,
            "external_action_performed": False,
            "model_used": False,
            "requires_analyst_review": True,
        }
    if name in CANDIDATE_FACT_TYPES:
        return _evaluate_candidate_assertions(name, document)
    if name == "review_reported_malware_indicators":
        rows = [(fact, f"o{index}") for index, fact in enumerate(document["facts"], 1)
                if fact["type"] == "malware_indicator_assertion"]
        for fact, _ in rows:
            validate_fact(fact)
        grouped = defaultdict(list)
        for fact, ref in rows:
            data = fact["data"]
            grouped[(fact["entity_id"], data["indicator_digest"])].append((fact, ref))
        findings = []
        for reports in grouped.values():
            states = {fact["data"]["match_state"] for fact, _ in reports}
            validity = {fact["data"]["validity"] for fact, _ in reports}
            if "matched" in states and "not_matched" in states:
                status = "conflicting_reported_match_states"
            elif "matched" in states and "expired" in validity:
                status = "reported_match_with_expired_indicator"
            elif "unknown" in states or "unknown" in validity:
                status = "reported_match_or_validity_unknown"
            elif "matched" in states:
                status = "reported_match_unverified"
            else:
                status = "reported_no_match_unverified"
            findings.append({"status": status, "references": [ref for _, ref in reports[:3]]})
        findings.sort(key=lambda row: (row["status"] == "reported_no_match_unverified", row["references"]))
        counts = Counter(row["status"] for row in findings)
        return {
            "version": "malware-indicator-assertion-review-v1",
            "skill": name,
            "role": "malware_memory_exploit",
            "status": "review_required" if rows else "no_reported_malware_indicator_assertions",
            "supplied_fact_count": len(rows),
            "reported_indicator_count": len(grouped),
            "status_counts": dict(sorted(counts.items())),
            "findings": findings[:MAX_FINDINGS],
            "omitted_finding_count": max(0, len(findings) - MAX_FINDINGS),
            "indicator_values_returned": False,
            "indicator_digest_returned": False,
            "source_digest_returned": False,
            "source_authenticity": "unverified",
            "indicator_reputation_verified": False,
            "threat_attribution": "unknown",
            "confidence": "unqualified",
            "external_actions_authorized": False,
            "external_action_performed": False,
            "model_used": False,
            "requires_analyst_review": True,
        }
    for fact in document["facts"]:
        if fact["type"] == "forensic_artifact":
            validate_fact(fact)
    rows = _rows(name, document)
    grouped = defaultdict(list)
    for fact, ref in rows:
        grouped[(fact["entity_id"], fact["data"]["artifact_digest"])].append((fact, ref))
    findings = []
    for reports in grouped.values():
        assertions = {(fact["data"]["state"], fact["data"]["integrity"], fact["data"]["custody"])
                      for fact, _ in reports}
        states = {fact["data"]["state"] for fact, _ in reports}
        if len(assertions) > 1 and ("present" in states and "absent" in states):
            status = "conflicting_assertions"
        elif any(fact["data"]["integrity"] == "mismatch" for fact, _ in reports):
            status = "reported_integrity_mismatch"
        elif any(fact["data"]["custody"] == "gap" for fact, _ in reports):
            status = "reported_custody_gap"
        elif any(fact["data"]["state"] in {"partial", "unknown"} for fact, _ in reports):
            status = "incomplete_artifact_assertion"
        else:
            status = "reported_artifact_available_unverified"
        findings.append({"status": status, "references": [ref for _, ref in reports[:3]]})
    findings.sort(key=lambda row: (row["status"] == "reported_artifact_available_unverified", row["references"]))
    status_counts = Counter(row["status"] for row in findings)
    return {
        "version": VERSION,
        "skill": name,
        "role": "dfir_evidence",
        "status": "review_required" if rows else "no_applicable_role_facts",
        "supplied_fact_count": len(rows),
        "reported_artifact_count": len(grouped),
        "reported_record_count": sum(fact["data"]["record_count"] for fact, _ in rows),
        "status_counts": dict(sorted(status_counts.items())),
        "findings": findings[:MAX_FINDINGS],
        "omitted_finding_count": max(0, len(findings) - MAX_FINDINGS),
        "source_authenticity": "unverified",
        "artifact_identity_verified": False,
        "artifact_bytes_inspected": False,
        "source_clocks_verified": False,
        "coverage_complete": False,
        "incident_status": "unknown",
        "confidence": "unqualified",
        "external_actions_authorized": False,
        "external_action_performed": False,
        "model_used": False,
        "requires_analyst_review": True,
    }
