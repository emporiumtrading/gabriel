"""Offline schema transfer audit. Prepared cases are regression data only."""
from collections import defaultdict
from hashlib import sha256
import json

from gabriel.identity import browser_table_facts as tables
from gabriel.identity.local_investigation import interpret, coordinate
from testing.gabriel_identity.specialist_benchmark import scenarios, fixture


def row_text(fact):
    kind = fact["type"]
    data = fact["data"].copy()
    if kind not in tables.KINDS:
        return ""
    if kind in tables.DERIVED:
        hidden, field, mapping = tables.DERIVED[kind]
        label = {check: descriptor for descriptor, check in mapping.items()}[
            data.pop(hidden)
        ]
        if field in data:
            assert data[field] == label
        data[field] = label
    if kind in {"binary_analysis_coverage", "memory_analysis_coverage"}:
        data[kind.split("_")[0] + "_analysis_stage"] = data.pop("analysis_stage")
    record = {"entity id": fact["entity_id"], "event time": fact["event_time"], **data}
    if not fact["entity_id"]:
        record.pop("entity id")
    if any(v is None for v in record.values()):
        return ""
    return "\t\t" + "\t".join(record) + "\n\t" + "\t".join(map(str, record.values()))


def sample(doc, ref):
    text = "\n".join(filter(None, map(row_text, doc["facts"])))
    return interpret(
        doc["case_id"],
        ref,
        ref,
        sha256(text.encode()).hexdigest(),
        doc["as_of"],
        text,
        dict(
            source_url="https://audit.invalid/",
            reported_page_candidates=[],
            read_only_candidates=[],
            read_only_candidate_count=0,
        ),
        dict(title="Operations", headings=[]),
    )


def views(doc):
    groups = defaultdict(list)
    for f in doc["facts"]:
        groups[f["evidence_id"]].append(f)
    return [sample(dict(doc, facts=group), ref) for ref, group in groups.items()]


def audit():
    by_role = {}
    for row in scenarios():
        doc = fixture(row, False)
        report = coordinate(doc["case_id"], views(doc))
        results = by_role.setdefault(row["role"], dict(executed=[], unreached=[]))
        ran = row["skill"] in report["catalog"]["by_role"][row["role"]]["executed"]
        results["executed" if ran else "unreached"].append(row["skill"])
    return by_role


if __name__ == "__main__":
    print(json.dumps(audit(), indent=2, sort_keys=True))
