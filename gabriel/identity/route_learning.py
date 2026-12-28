"""Local supervised ranking from revocable, reviewed organization preferences."""
from collections import Counter, defaultdict
from fractions import Fraction
import json

from gabriel.identity.specialist_contracts import ROLES

VERSION = "gabriel-route-v1"


def examples(references, case):
    """One observation per source case and lead. Conflicting labels abstain."""
    labels = defaultdict(set)
    for item in references:
        m = item.metadata
        if (
            m["scope"] != "organization"
            or m["kind"] != "preference"
            or m["case_id"] == str(case)
            or not m["topic"].startswith("routing.")
            or m.get("status") != "analyst_validated_reference"
            or m.get("content_integrity") != "verified_on_this_read"
        ):
            continue
        raw = item.reveal()
        try:
            record = json.loads(raw)
            if (
                type(record) is not list
                or len(record) != 3
                or not all(type(v) is str for v in record)
            ):
                continue
            version, lead, next_role = record
            if (
                version == VERSION
                and lead in ROLES
                and next_role in ROLES
                and lead != next_role
            ):
                labels[m["case_id"], lead].add(next_role)
        except (ValueError, RecursionError):
            continue
    return [
        (case, lead, next(iter(targets)))
        for (case, lead), targets in labels.items()
        if len(targets) == 1
    ]


def fit(rows):
    counts = Counter(rows)
    order = counts.most_common()
    if not order or (len(order) > 1 and order[0][1] == order[1][1]):
        return None
    return order[0][0]


def recommendation(rows, lead, options):
    """Retrain on each eligible decision. Compare with the default first choice."""
    labels = [label for _, source, label in rows if source == lead and label in options]
    if len(labels) < 4 or len(options) < 2:
        return None
    hits = sum(
        fit(labels[:i] + labels[i + 1 :]) == label for i, label in enumerate(labels)
    )
    baseline = labels.count(options[0])
    winner = fit(labels)
    if not winner or hits <= baseline or Fraction(hits, len(labels)) < Fraction(3, 4):
        return None
    return winner
