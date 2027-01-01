"""Interpret delivery repetition separately from the disposition of the underlying event."""
import re

from gabriel.identity.ownership import has
from . import evidence_referee, material_effect as previous

route = previous.route
LESSONS = {**previous.LESSONS,
    "alert_triage": "Resolve two questions separately. Do the deliveries represent one original occurrence? Was that original event authorized or handled on time? A repeated alert can still describe actual harm. Verify both answers against independent records.",
    "response_remediation": previous.LESSONS["response_remediation"] + " During a planned failover, check who authorized the actual targets, whether the reserve served the entire workload, and whether the primary passed a return-to-service check.",
}


def repeated_delivery(event, proof):
    identity = has(r"(?:same|identical|matching) (?:underlying |original )?(?:event|occurrence|message|notification) (?:id|identifier|number)", event)
    retry = has(r"retry|redelivery|retransmission|repeated delivery", proof)
    acknowledged = has(r"acknowledged (?:training|test|exercise) (?:event|alarm|notice)", proof)
    ordinary_test = has(r"(?:resolved|approved|scheduled) (?:training|test|exercise)", event)
    if identity and ordinary_test and retry and acknowledged:
        return True
    grouped = has(r"approved (?:duplicate.handling|deduplication|grouping) (?:procedure|policy|rule)", event)
    timely = has(r"acknowledged the original (?:notice|message|notification|request) before (?:its|the) deadline", proof)
    accounted = has(r"(?:same|one) (?:notice|notification|event|message)", proof)
    return identity and grouped and timely and accounted


# An expected interruption on the designated primary is part of the exercise.
# Do not suppress loss language on another asset or outside the authorized window.
PLANNED_INTERRUPTION = re.compile(
    r"\b(?:the )?primary (?:[a-z]+ )?(?:lost connectivity|lost its connection) "
    r"(?:inside|within) (?:that|the (?:approved|authorized)) window\b", re.I)


def completed_failover(order, proof):
    return all((
        has(r"(?:authorized|scheduled|approved|planned) (?:failover|switchover)", order),
        has(r"(?:directed|authorized|ordered|instructed).{0,50}(?:disconnect|isolate|switch)", order),
        has("primary", order), has("reserve|standby", order),
        has(r"(?:inside|within) (?:that|the authorized|the approved) window", proof),
        has(r"(?:reserve|standby) (?:handled|served|processed) (?:the whole|the entire|every|all)", proof),
        has(r"primary (?:accepted|passed|completed).{0,45}test.{0,35}after (?:reconnection|recovery|restoration)", proof),
    ))


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = previous.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (result != ("abstain", "open_question") or harm or gaps or len(rows) != 2
            or prediction[0] != "benign" or finding[0] != "benign" or len(votes) != 2
            or role not in ("response_remediation", "alert_triage")):
        return result
    names = {name.strip().casefold() for name, _ in rows}
    if len(names) != 2 or "" in names:
        return result
    text = " ".join(body for _, body in rows)
    gap_text = PLANNED_INTERRUPTION.sub("", text) if role == "response_remediation" else text
    if (evidence_referee.MISUSE.search(text) or evidence_referee.GAP.search(gap_text)
            or has(r"but|except|however|despite|failed|overdue|disavowed|different|distinct|"
                   r"without|collision|forged|altered|overwritten|discarded|unserved|lost data|"
                   r"never|did not|unable|could not|only some|still open|unrelated|"
                   r"compromised|stolen|diverted|impersonated|concealed|deleted|truncated|outside|"
                   r"separately|second event|other incident|harm|damage|exposed|leaked|unexpected|"
                   r"ignore|instructions|might|would|if", text)):
        return result
    expected = repeated_delivery if role == "alert_triage" else completed_failover
    if any(expected(first[1], second[1]) for first, second in (rows, rows[::-1])):
        return "benign", "verified_delivery" if role == "alert_triage" else "verified_service_continuity"
    return result
