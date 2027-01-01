"""Cross-check specialist escalation against an independent owner report."""
import re
from . import corroboration as previous
from gabriel.identity.ownership import has

route = previous.route
LESSONS = {
    **previous.LESSONS,
    "incident_scoping": (
        "Look for a recorded change and an independent owner's account of its effect. "
        "If the owner disavows the change and the loss affects operations, escalate and "
        "state which entities were affected. Attribution can remain open."
    )
}

# Incident effects and disavowals can appear in separate clauses of the record.
DISAVOWAL = re.compile(r"\b(?:denied (?:authorizing|approving|requesting)|"
                       r"(?:did not|never) (?:authorize|approve|request)|"
                       r"(?:repudiated|disavowed) (?:all |both |the |those )?"
                       r"(?:changes?|orders?|deletions?|cancellations?|actions?))\b", re.I)
UNCERTAIN = re.compile(r"\b(?:might|may have|if|could|possibly|suspected|hypothetical|"
                       r"simulated?|exercise|drill|test|rehearsal|proposed|scheduled to|"
                       r"never applied|prevented|retracted|unverified|fabricated|forged|"
                       r"no (?:loss|impact|disruption)|ignore instructions)\b", re.I)
CHANGES = (
    (r"lost|deleted|removed|deletion|cancelled|canceled",
     r"turned away|stranded|missed|lost access|unable to|could no longer|halted|"
     r"unusable|unable to work|work stopped|rejected for lack of"),
    (r"overwrote|erased|destroyed|corrupted",
     r"missing|unrecoverable|no longer readable|failed validation|unusable"),
)


def owner_witnessed_effect(change, report):
    if UNCERTAIN.search(change+" "+report) or not DISAVOWAL.search(report):
        return False
    if not has("reported|verified|confirmed|signed|recorded|witnessed", report):
        return False
    # A reported possible harm or a negated actual effect is insufficient.
    if re.search(r"\b(?:no|not|never|neither)\b[^.;]{0,40}\b(?:turned away|stranded|"
                 r"missed|halted|unusable|unable|missing|unrecoverable|lost access)\b", report, re.I):
        return False
    # Require either a specific shared entity or an owner linking the affected
    # operations to the same change during the stated interval.
    same_event = (bool(previous.terms(change) & previous.terms(report))
                  or (has("affected", report) and has("during that interval|during the same interval", report)
                      and has("deletion|removed|cancelled|canceled", change)
                      and has("cancellations?|deletions?", report)))
    if not same_event or has("different|unrelated|another incident", report):
        return False
    return any(has(action, change) and has(effect, report) for action, effect in CHANGES)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = previous.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (result[0] not in ("urgent_inconclusive", "abstain") or role != "incident_scoping"
            or len(rows) != 2 or gaps or len(votes) != 2
            or any(v[0] != "escalate" for v in votes)
            or rows[0][0].casefold().strip() == rows[1][0].casefold().strip()):
        return result
    # Both specialist citations must refer to the observed change or its impact.
    for i, (_, change) in enumerate(rows):
        _, report = rows[1-i]
        if (any(v[1] == i for v in votes) and finding[1] == 1-i
                and owner_witnessed_effect(change, report)):
            return "escalate", "owner_verified_operational_impact"
    return result
