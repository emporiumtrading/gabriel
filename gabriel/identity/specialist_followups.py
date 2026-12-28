"""Rebuild open checks from the current verified views, never a prior model vote."""
from gabriel.identity.hermes_dispatch import SIGNALS, catalog_checks


QUESTIONS = {
    "reported_integrity_mismatch_count": "Does a second copy match the original digest and collection record?",
    "reported_custody_gap_count": "Which transfer of custody lacks a receipt?",
    "reported_source_missing_count": "Can another authorized source account for the missing artifact?",
    "reported_assertions_conflict_unresolved_count": "Do both reports describe the same artifact and collection time?",
    "reported_control_gap_count": "Does the effective control differ from the approved baseline?",
    "reported_posture_gap_count": "Is the reported configuration still effective on this resource?",
    "reported_write_exposure_count": "Do effective policies and independent access logs support the reported write exposure?",
    "readiness_evidence_incomplete_count": "Which recovery prerequisites are still unverified?",
    "reported_check_failed_count": "Does the most recent restore test reproduce the failure?",
    "conflicting_assertions_count": "Which independent source can reconcile the conflicting assertions?",
    "conflicting_observations_count": "Do the observations refer to the same subject and time window?",
    "expired_assertion_count": "Has a current independent source renewed or withdrawn this assertion?",
    "stale_observation_count": "Is there a newer observation of the same behavior?",
    "reported_unauthorized_activity_count": "Which independent audit record confirms the reported action and denial?",
    "reported_activity_authority_unknown_count": "Was the activity covered by a matching grant or approved change?",
    "unauthorized_source_assertion_count": "Is this source authorized for the current investigation?",
    "reported_unresolved_high_or_critical_count": "Is the alert still open after checking for duplicates and later disposition?",
    "reported_adverse_state_count": "When did the sensor last deliver a complete interval?",
    "reported_outside_tolerance_count": "Does the deviation persist against the current sensor baseline?",
    "reported_false_negative_count": "Did the rule miss the positive control under the same engine configuration?",
    "conflicting_trial_count": "Which fixture or configuration changed between the conflicting trials?",
    "incomplete_check_count": "Which response dependencies still need verification?",
    "enabled_unused_90_day_count": "Is the account still required and when was its last verified use?",
    "unverified_clock_count": "Can an independent timestamp establish the clock offset?",
    "verification_incomplete": "Can the original source and its collection receipt be verified?",
}


def open_checks(samples, roles):
    eligible = set()
    for sample in samples:
        stats = sample.get("table_stats", {})
        if (sample.get("table_kinds") and stats.get("accepted")
                and not stats.get("skipped") and not stats.get("provisional")):
            eligible.add(sample["evidence"])
    if not eligible:
        return []
    owners = catalog_checks()
    checks = set()
    for owner, result in roles.items():
        for check in result["additional_skills"]:
            refs = tuple(dict.fromkeys(check["evidence"]))
            if (not check["executed"] or not refs or not eligible.issuperset(refs)
                    or owners.get(check["name"]) != owner):
                continue
            for code in QUESTIONS:
                value = check["metrics"].get(code)
                if type(value) is int and value > 0:
                    checks.add((owner, code, refs))
    return [dict(owner=owner, signal=code, summary=SIGNALS[code], question=QUESTIONS[code],
                 evidence=list(refs)) for owner, code, refs in sorted(checks)]


def basis(report, tab, options):
    """A cross-tab aggregate cannot direct an individual tab."""
    here = {row["evidence"] for row in report.get("sources", ()) if row["tab"] == tab}
    return tuple(sorted((item["owner"], item["signal"], tuple(item["evidence"]))
                        for item in report.get("specialist_followups", ())
                        if item["owner"] in options and item["evidence"]
                        and here.issuperset(item["evidence"])))


def outstanding(report, tab, options):
    groups = {}
    for owner, signal, _ in basis(report, tab, options):
        groups.setdefault(owner, set()).add(signal)
    return {role: sorted(codes) for role, codes in sorted(groups.items())}


def used_model(sample):
    plan = (sample.get("routing") or {}).get("supervision", {})
    return bool(plan.get("lead")) and plan.get("check_routing") not in {
        "registered owner", "sole reporting specialist"
    }


def resume(packet, report, tab, current):
    """Reconsider earlier checks only when an eligible route is still open."""
    sources = basis(report, tab, packet["options"])
    if not any(refs != (current,) for _, _, refs in sources):
        return False
    groups = outstanding(report, tab, packet["options"])
    packet.update(options=list(groups), role_signals=groups)
    return True
