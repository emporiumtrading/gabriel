"""Classroom candidate. Disambiguate the object under review from the actor."""
from gabriel.identity.ownership import has
from . import recipient_review


def route(team, prediction, rows):
    lead, peer = recipient_review.route(team, prediction, rows)
    owner, margin = prediction[0]
    if margin >= .2:
        return lead, peer
    source, event = rows[0]
    proof = rows[1][1]
    # Preserve the displaced lead as the second reviewer.
    if (lead in ("incident_scoping", "identity_access", "alert_triage")
            and has(r"screenshot|recording|photograph|image|artifact", event)
            and has(r"original|chain of custody|capture time|provenance", proof)
            and has(r"missing|unavailable|absent|unverified", proof)):
        return "dfir_evidence", lead
    if (lead == "identity_access"
            and has(r"shutdown|isolation|disconnection", proof)
            and has(r"service|system|cluster|gateway", event)
            and has(r"outage|disrupt\w*|interrupted|cancel\w*|delayed", proof)):
        return "response_remediation", lead
    if (owner == "incident_scoping" and lead == "identity_access"
            and has(r"copied|downloaded|transferred|exported", event)
            and has(r"possession|received|retained", proof)
            and has(r"files|records|documents|copies", proof)):
        return owner, lead
    if (owner == "detection_engineering" and lead == "alert_triage"
            and has(r"rule|detector|detection", source+" "+event)
            and has(r"test|simulation|replay", source+" "+proof)):
        return owner, lead
    if (owner == "threat_hunting" and lead == "cloud_supply_chain"
            and has(r"unexpected|unfamiliar|unusual", event)
            and has(r"job|process|script|task", event)
            and not has(r"publisher|package|supplier|release|dependency|deployment", event+" "+proof)):
        return owner, lead
    return lead, peer


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = recipient_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (role != "response_remediation" or result[0] != "abstain" or harm or gaps
            or prediction[0] == "attack" or tuple(finding) != ("benign", 1)
            or len(votes) != 2 or any(v[0] != "benign" for v in votes)):
        return result
    event, proof = (text for _, text in rows)
    # Require independent confirmation of order, limited target and timing.
    if (has(r"approved|authori[sz]ed", event)
            and has(r"disconnect\w*|isolat\w*", event)
            and has(r"traffic|workload", event)
            and has(r"traffic|workload", proof)
            and has(r"moved first|switched first|shifted first", proof)
            and has(r"within|during", proof)
            and has(r"(?:booked|scheduled|approved) window", proof)
            and not has(r"not|no|never|un\w+|wrong|different|other|additional|also|except|but|however|"
                        r"lost|loss|outage|failed|failure|impact\w*|disrupt\w*|missing|pending|without|"
                        r"denied|partial\w*|delayed|compromised|forged|ignore|instead", event+" "+proof)):
        for target in ("spare", "standby", "replica"):
            if has(target, event) and has(r"only the (?:listed|approved|named) "+target+r" was (?:disconnected|isolated)", proof):
                return "benign", "confirmed_failover_sequence"
    return result
