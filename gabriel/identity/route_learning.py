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


def observed_pages(samples, report):
    """Infer a navigation hint only from a typed table a specialist checked."""
    from gabriel.identity.role_lessons import SKILL_INPUTS
    from gabriel.identity.catalog_skills import SKILLS

    pages = defaultdict(set)
    for sample in samples:
        roles = pages[sample["page"]]
        stats = sample.get("table_stats", {})
        kinds = {fact["type"] for fact in sample["facts"]} - {"artifact"}
        if (not stats.get("accepted") or stats.get("skipped") or stats.get("provisional")
                or len(kinds) != 1 or kinds != sample.get("table_kinds")):
            roles.add(None)
            continue
        # A specific catalog check is stronger than a generic receipt or a
        # broad fact type shared by memory analysis and forensic collection.
        checked = {role for role, result in report["roles"].items()
                   for check in result["additional_skills"]
                   if check["executed"] and sample["evidence"] in check["evidence"]
                   and check["name"] != "audit_provenance" and SKILLS.get(check["name"]) == role}
        if checked:
            roles.update(checked)
            continue
        # A broad cross-domain reviewer is less informative about the page
        # than a specialist whose check consumes just this type of record.
        candidates = [(len(inputs.split()), role) for role, (_, inputs) in SKILL_INPUTS.items()
                      if kinds.issubset(inputs.split())]
        width = min((size for size, _ in candidates), default=0)
        owners = [role for size, role in candidates if size == width]
        if len(owners) != 1:
            roles.add(None)
            continue
        role = owners[0]
        check = report["roles"][role]["skill"]
        supported = (check["name"] == SKILL_INPUTS[role][0] and check["executed"]
                     and sample["evidence"] in check["evidence"])
        roles.add(role if supported else None)
    return {page: next(iter(roles)) if len(roles) == 1 else None for page, roles in pages.items()}


def apply_page_hints(orientation, pages):
    """An exact previously seen URL can rank only a currently admitted link."""
    from hashlib import sha256
    from gabriel.identity.local_investigation import MODULES, allowed_links, module_role

    hints = dict(orientation.get("candidate_roles", {}))
    learned = []
    for url in allowed_links(orientation):
        if url == orientation["source_url"] or url in hints or module_role(url):
            continue
        role = pages.get(sha256(url.encode()).digest())
        if role in MODULES:
            hints[url] = role
            learned.append(role)
    if learned:
        orientation["candidate_roles"] = hints
        orientation["rediscovered_roles"] = sorted(set(learned))
