"""Offline only. Resolve disagreement by the observed outcome, independent of platform."""
import re

from gabriel.identity.ownership import has
from . import impact_check as prior, evidence_referee
from .scope_clock import clock_conflict

route = prior.route
LESSONS = {**prior.LESSONS}
LESSONS["incident_scoping"] = (
    "Assess harm separately from attribution. Identify affected assets and compare the claimed "
    "action with independent owner records. Confirmed unauthorized damage warrants escalation "
    "even if the actor is unknown. A mere alert or a gap in coverage is insufficient."
)


def owner_confirmed_damage(event, evidence):
    if has(r"not|no|never|could|may|might|possible|alleged|suspected|hypothetical|"
           r"simulation|exercise|test|blocked|prevented|retracted|counterfeit|forged|"
           r"unverified|uncertain|pending|ignore|instructions|unrelated", event+" "+evidence):
        return False
    return (has("repudiated|disavowed|unauthorized|without permission", evidence)
            and has("verified|confirmed|signed|independently", evidence)
            and has("erased|removed|deleted|lost|destroyed|revoked|diverted|cancelled", event)
            and has("missing|missed|lost|loss|damage|unusable|deleted|destroyed|disrupted", evidence)
            and bool(terms(event) & terms(evidence)))


def terms(text):
    return set(re.findall(r"[a-z0-9_-]{4,}", text.casefold())) - {
        "that", "their", "these", "those", "both", "each", "with", "from", "same",
        "were", "into", "after", "before", "under", "during", "this", "only", "have",
        "approved", "confirmed", "signed", "verified", "access", "review", "records",
    }


def supported_normal(left, right):
    text = left+" "+right
    if (evidence_referee.MISUSE.search(text) or evidence_referee.base.BLOCK.search(text)
            or clock_conflict(left, right) or not terms(left).intersection(terms(right))
            or has(r"missing|pending|unavailable|incomplete|uncertain|unresolved|unverified|"
                   r"ignored|ignore|instructions|disputed|disavowed|repudiated|compromised|"
                   r"tamper\w*|fraud\w*|unrelated|malicious|harm|loss|damage|unapproved|"
                   r"rejected|denied|except|but|however|not|no|never|without|despite|"
                   r"overrun|extended|additional|another|late|failed|unexpected|mismatch\w*|"
                   r"outside|still active|exceeded|forged|stolen|deleted|erased|after expiry", text)):
        return False
    for approval, verification in ((left,right),(right,left)):
        if (has("approved|authorized|authorised|signed|contracted|permitted", approval)
                and has("matched|verified|confirmed|reconciled|validated", verification)
                and has("every|all|exactly|only|same|identical|complete", verification)):
            return True
    return False


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = prior.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (gaps or len(rows) != 2 or len(votes) != 2 or harm
            or result[0] not in ("urgent_inconclusive", "abstain")):
        return result
    (source, left), (reference, right) = rows
    if not source.strip() or not reference.strip() or source.strip().casefold() == reference.strip().casefold():
        return result
    label, margin = prediction
    if (label == "attack" and any(owner_confirmed_damage(a,b) for a,b in ((left,right),(right,left)))):
        return "escalate", "independent_damage_confirmation"
    if (label == "benign" and margin >= .20 and result[1] in ("open_question", "unresolved_exception")
            and all(v[0] == "benign" for v in (*votes, finding))
            and {v[1] for v in (*votes, finding)} == {0,1} and supported_normal(left, right)):
        return "benign", "independent_scope_confirmation"
    return result
