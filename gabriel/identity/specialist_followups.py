"""Rebuild open checks from the current verified views, never a prior model vote."""
from collections import defaultdict
from datetime import datetime

from gabriel.identity.catalog_telemetry_triage import severe_signal
from gabriel.identity.hermes_dispatch import SIGNALS, catalog_checks


QUESTIONS = {
    "check_backfill": "Were missing events backfilled? A later healthy reading cannot verify earlier coverage.",
    "check_disposition": "Does the resolution refer to the original alert ID? Matching summaries cannot establish closure.",
    "check_measurement_conflict": "Which source can independently reconcile these simultaneous readings?",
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
    "reported_uncertain_severe_count": "Can the original alert register verify the count and current status?",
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


def _measurements(samples, eligible):
    """Only compare validated rows on the same tab with the same subject and measurement."""
    groups = defaultdict(list)
    for sample in samples:
        ref = sample["evidence"]
        if ref not in eligible:
            continue
        for fact in sample.get("facts", ()):
            kind = fact["type"]
            if (kind not in {"telemetry_metric", "triage_signal"} or kind not in sample["table_kinds"]
                    or not fact.get("entity_id") or fact.get("evidence_id") != ref):
                continue
            data = fact["data"]
            if kind == "telemetry_metric":
                fields = ("unit", "source_kind", "expected", "tolerance", "window_seconds", "authorized")
                outside = abs(data["expected"] - data["observed"]) > data["tolerance"]
                issue = data["state"] in {"degraded", "unavailable"} or outside
                normal = data["state"] == "healthy" and not outside
                seconds = data["window_seconds"]
            else:
                if data["severity"] not in {"high", "critical"}:
                    continue
                fields = ("severity", "count", "baseline_count", "linked", "authorized", "confidence")
                issue = data["state"] == "open" and data["count"] > 0
                normal = data["state"] == "resolved"
                seconds = 0
            key = (sample["tab"], fact["entity_id"], kind, data["check"], tuple(data[k] for k in fields))
            instant = datetime.fromisoformat(fact["event_time"].replace("Z", "+00:00"))
            groups[key].append((instant, ref, issue, normal, seconds))

    return groups


def _changes(samples, eligible):
    for (_, _, kind, name, _), rows in _measurements(samples, eligible).items():
        if len(rows) < 2:
            continue
        latest = max(row[0] for row in rows)
        final = [row for row in rows if row[0] == latest]
        good = [row[1] for row in final if row[3]]
        if not good:
            continue
        if any(row[2] for row in final):
            yield name, "check_measurement_conflict", tuple(sorted({row[1] for row in final}))
            continue
        if not all(row[3] for row in final):
            continue
        prior = [row for row in rows if row[2]]
        if not prior:
            continue
        at = max(row[0] for row in prior)
        before = [row for row in rows if row[0] == at]
        if not all(row[2] for row in before) or (latest - at).total_seconds() < final[0][4]:
            continue
        earlier = sorted({row[1] for row in before})
        if set(earlier).intersection(good):
            continue
        code = "check_backfill" if kind == "telemetry_metric" else "check_disposition"
        yield name, code, tuple(earlier + sorted(set(good)))


def open_checks(samples, roles):
    retained = {s["evidence"] for s in samples}
    eligible = set()
    for sample in samples:
        stats = sample.get("table_stats", {})
        if (sample.get("table_kinds") and stats.get("accepted")
                and not stats.get("skipped") and not stats.get("provisional")):
            eligible.add(sample["evidence"])
    if not eligible:
        return []
    # The same skill may have reviewed several unrelated summaries. Keep
    # each alert question tied to the views that actually support its state.
    alerts = defaultdict(lambda: defaultdict(set))
    for sample in samples:
        ref = sample["evidence"]
        if ref in eligible and "triage_signal" in sample["table_kinds"]:
            for fact in sample.get("facts", ()):
                if fact["type"] == "triage_signal" and fact.get("evidence_id") == ref:
                    data = fact["data"]
                    alerts[data["check"]][severe_signal(data)].add(ref)
    owners = catalog_checks()
    checks = set()
    reviewed = defaultdict(set)
    for owner, result in roles.items():
        for check in result["additional_skills"]:
            refs = tuple(dict.fromkeys(check["evidence"]))
            if (not check["executed"] or not refs or not retained.issuperset(refs)
                    or owners.get(check["name"]) != owner):
                continue
            complete = eligible.issuperset(refs)
            if complete:
                reviewed[check["name"]].update(refs)
            for code in QUESTIONS:
                value = check["metrics"].get(code)
                if type(value) is int and value > 0:
                    sources = refs if complete else ()
                    if check["name"] in alerts and code in {
                        "reported_uncertain_severe_count", "reported_unresolved_high_or_critical_count"
                    }:
                        sources = tuple(r for r in refs if r in alerts[check["name"]][code])
                    if sources:
                        checks.add((owner, code, sources))
    # The same skill can execute separately on successive evidence batches.
    for name, code, sources in _changes(samples, eligible):
        if reviewed[name].issuperset(sources):
            checks.add((owners[name], code, sources))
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



class CaseQuestions:
    """Transient index reconstructed newest-first from verified same-case runs."""

    def __init__(self, case):
        self.case = str(case)
        self.pages = {}

    @staticmethod
    def readings(sample, report):
        stats = sample.get("table_stats", {})
        if not stats.get("accepted") or stats.get("skipped") or stats.get("provisional"):
            return
        ref = sample["evidence"]
        owners = catalog_checks()
        ran = {run["name"] for owner, result in report["roles"].items()
               for run in result["additional_skills"]
               if run["executed"] and owners.get(run["name"]) == owner and ref in run["evidence"]}
        captured = datetime.fromisoformat(sample["when"].replace("Z", "+00:00"))
        for (_, entity, kind, name, fields), rows in _measurements([sample], {ref}).items():
            if name not in ran:
                continue
            at = max(row[0] for row in rows)
            latest = [row for row in rows if row[0] == at]
            if at > captured or len(latest) != 1:
                continue
            _, _, issue, normal, interval = latest[0]
            yield (entity, kind, name, fields), (captured, at, issue, normal, interval)

    def remember(self, case, samples, report, visited):
        if str(case) != self.case:
            raise ValueError("case_changed")
        by_page = defaultdict(list)
        for sample in samples:
            by_page[sample["page"]].append(sample)
        for page, views in by_page.items():
            if page in self.pages:
                continue
            # Duplicate tabs may show different filters at the same URL.
            self.pages[page] = {}
            if len(views) == 1:
                for key, (captured, at, issue, _, _) in self.readings(views[0], report):
                    if issue:
                        self.pages[page][key] = (captured, at)
        for pages in visited.values():
            for page in pages:
                self.pages.setdefault(page, {})

    def match(self, case, sample, report, options):
        if str(case) != self.case or not (prior := self.pages.get(sample["page"])):
            return {}
        groups = {}
        for key, (captured, at, _, normal, interval) in self.readings(sample, report):
            owner = catalog_checks()[key[2]]
            if not normal or key not in prior or owner not in options:
                continue
            old_capture, old_at = prior[key]
            if captured <= old_capture or at <= old_at or (at-old_at).total_seconds() < interval:
                continue
            code = "check_backfill" if key[1] == "telemetry_metric" else "check_disposition"
            groups[owner] = [code]
        return groups


def rank_checks(packet, case, sample, report, history=None):
    """Current questions outrank historical navigation hints. Never reuse old citations."""
    from gabriel.identity import hermes_dispatch as routing

    if (packet["conflict"] or packet.keys() - {"options", "prior", "gaps", "pending", "last", "conflict"}
            or any(q["owner"] in packet["options"] and
                   (q.get("outcome_change") or sample["evidence"] in q["evidence"])
                   for q in report.get("event_questions", ()))):
        return packet, False, {}
    fresh = {key: value for key, value in packet.items() if key != "pending"}
    ref = sample["evidence"]
    if resume(fresh, report, sample["tab"], ref):
        return fresh, True, {}
    stats = sample.get("table_stats", {})
    if not sample.get("table_kinds") or stats.get("skipped") or stats.get("provisional"):
        return packet, False, {}
    checks = [name for name in routing.cited_checks(report, ref)
              if catalog_checks()[name] in packet["options"]]
    if checks:
        routing.bind_checks(fresh, checks, report, ref)
        if any(fresh.get("check_signals", fresh.get("role_signals", {})).values()):
            return fresh, False, {}
    if history and not any(q["state"] == "prompt_review" for q in report["priorities"]):
        recalled = history.match(case, sample, report, packet["options"])
        if recalled:
            fresh.pop("cited_checks", None)
            fresh.pop("check_signals", None)
            fresh.update(options=sorted(recalled), role_signals=recalled)
            return fresh, False, recalled
    if checks and "pending" not in packet:
        return fresh, False, {}
    return packet, False, {}
