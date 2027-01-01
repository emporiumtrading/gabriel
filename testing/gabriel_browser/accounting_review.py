"""Hold a clearance when the collector and archive counts do not reconcile."""
import re
from . import outcome_review
from .outcome_review import route


COUNT = r"([0-9]{1,12})\b"
PRODUCED = re.compile(r"\b(?:advanced by|counted|recorded|generated|produced|emitted|expected) "+COUNT, re.I)
RECEIVED = re.compile(r"\b(?:delivered|archived|received|stored|retained|ingested) (?:(?:only|all) )?"+COUNT, re.I)
SUBJECT = re.compile(r"[a-z][a-z0-9-]*", re.I)


def subject(text):
    tokens = [t for t in SUBJECT.findall(text.casefold()) if t not in
              {"the", "a", "an", "and", "but", "later", "only", "all", "counter"}]
    return tuple(tokens[-2:])


def shortfall(rows):
    (_, event), (_, record) = rows
    counts = list(PRODUCED.finditer(event))
    if len(counts) != 1:
        return False
    count = counts[0]
    expected = int(count[1])
    source = subject(event[:count.start()])
    totals = []
    matched = []
    for clause in re.split(r"[.;!?]|\b(?:while|whereas|but|and)\b", record, flags=re.I):
        for receipt in RECEIVED.finditer(clause):
            totals.append(int(receipt[1]))
            if source and subject(clause[:receipt.start()]) == source:
                matched.append(totals[-1])
    # A complete second source cannot resolve a short first source. If
    # ownership is ambiguous, request reconciliation instead of clearing.
    return any(value < expected for value in (matched or totals))


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = outcome_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if role == "telemetry_health" and result[0] == "benign" and shortfall(rows):
        return "abstain", "unreconciled_telemetry_counts"
    return result
