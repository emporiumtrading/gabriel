"""Turn supported aggregate categories into questions, never positive detections."""
from datetime import datetime, timezone, timedelta
from uuid import UUID, uuid5

from gabriel.identity.local_investigation import additional_skills
from gabriel.identity.specialist_analysis import validate_document

QUESTIONS = {
    ("access", "task_event"): ("scheduled_task", "execution"),
    ("access", "share_event"): ("smb_lateral_movement", "access"),
    ("access", "remote_login"): ("remote_access", "authentication"),
    ("resources", "archive"): ("data_staging_exfiltration", "staging"),
    ("window", "task"): ("scheduled_task", "execution"),
    ("window", "share"): ("smb_lateral_movement", "access"),
    ("window", "dns"): ("dns_tunneling", "network"),
    ("signals", "registry"): ("registry_persistence", "persistence"),
}
FIELDS = {
    "window": "eventclass",
    "access": "access",
    "resources": "category",
    "signals": "signal",
}


def reviews(case, receipts, samples, valid_device):
    # A separate bounded document avoids displacing any primary analyst facts.
    facts = []
    refs = {}
    seen = set()
    for receipt, sample in zip(receipts, samples, strict=True):
        stage = receipt["stage"]
        if stage.startswith("follow_"):
            stage = "window"
        if stage not in FIELDS:
            continue
        at = datetime.fromisoformat(sample["when"].replace("Z", "+00:00"))
        # Bound the typed document by deduplicating hypotheses across all
        # receipts. The chronology and row comparisons retain every source.
        for index, row in enumerate(receipt["rows"], 1):
            question = QUESTIONS.get((stage, row.get(FIELDS[stage])))
            if (
                not question
                or question in seen
                or not valid_device(row.get("device", ""))
            ):
                continue
            if (
                not 0 <= row["starttime"] <= row["endtime"] <= at.timestamp()
                or row["count"] <= 0
            ):
                continue
            seen.add(question)
            behavior, signal = question

            def alias(value):
                return str(uuid5(UUID(case), value))

            entity = alias("device/" + row["device"].lower())
            evidence = sample["evidence"]
            refs[evidence] = receipt["ref"]
            instant = datetime.fromtimestamp(row["endtime"], timezone.utc)
            facts.append(
                dict(
                    type="hunt_observation",
                    entity_id=entity,
                    id=alias(f"review/{evidence}/{index}"),
                    evidence_id=evidence,
                    evidence_digest=receipt["digest"],
                    event_time=instant.isoformat().replace("+00:00", "Z"),
                    data=dict(
                        observation_id=alias(f"question/{evidence}/{index}"),
                        correlation_id=alias(entity + "/" + behavior),
                        behavior=behavior,
                        signal=signal,
                        state="unknown",
                        authorized="unknown",
                        baseline="unknown",
                        # One source clock tick. Never treat a question as enduring evidence.
                        valid_until=(instant + timedelta(seconds=1))
                        .isoformat()
                        .replace("+00:00", "Z"),
                    ),
                )
            )
    if not facts:
        return []
    doc = dict(
        version="specialist-facts-v1",
        case_id=case,
        as_of=samples[-1]["when"],
        facts=facts,
    )
    validate_document(doc, case)
    runs = additional_skills("threat_hunting", doc)
    for run in runs:
        run["evidence"] = [refs[e] for e in run["evidence"]]
        run["status"] = "hypothesis_only_authorization_and_baseline_unknown"
    return runs
