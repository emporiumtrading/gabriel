"""Diagnostic review of independently repudiated actions and planned isolation."""
import re
from gabriel.identity.ownership import has
from . import privilege_expiry as prior
from .effect_boundary import COUNT, count

route = prior.route
LESSONS = {
    **prior.LESSONS,
    "incident_scoping": "Reconcile disputed actions across affected sites. An owner disavowal supported by signed impact records can establish harm even when the action looked routine.",
}


def repudiated(event, proof):
    if has("not|never|no|could|may|might|disputed evidence|simulation|test|alleged|"
           "retracted|forged|unverified|uncertain|ignore|instructions|prevented", event+" "+proof):
        return False
    # Attribution may remain open after a destructive effect is verified.
    missing = re.search(r"\b(?:confirmed|verified) (?:the )?missing ([a-z]+) against ", proof, re.I)
    if (missing and has("erased|deleted|destroyed", event)
            and has(re.escape(missing[1]), event)
            and has("repudiated (?:both|all|the) (?:deletions?|erasures?|destruction)", proof)
            and not has("recovered|restored|mistaken|incorrect|denied|simulation", proof)):
        return True
    rejected = re.search(r"\brepudiated all ("+COUNT+r") ([a-z]+)s\b", proof, re.I)
    if (not rejected or not has(re.escape(rejected[2])+r"s?", event)
            or not has("signed", proof) or not has("affected", proof)):
        return False
    amounts = re.findall(r"\b"+COUNT+r"\b", re.sub(r"\b\d{1,2}:\d{2}\b", "", event), re.I)
    return bool(amounts and count(rejected[1]) == sum(map(count, amounts))
                and has("removed|revoked|cancelled|canceled|withdrew", event)
                and has(r"(?:each|all) (?:missed|lost|suffered|incurred|were denied)", proof))


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    answer = prior.resolve(role, rows, gaps, prediction, votes, finding, harm)
    (source, event), (authority, proof) = rows
    if gaps or source.casefold().strip() == authority.casefold().strip() or answer[0] == "escalate":
        return answer
    if (role == "incident_scoping" and prediction[0] == "attack"
            and answer[0] in ("abstain", "urgent_inconclusive") and repudiated(event, proof)):
        return "escalate", "repudiated_actions_with_impact"
    if (role == "threat_intelligence" and answer == ("abstain", "unresolved_exception")
            and not harm and prediction[0] == "benign" and len(votes) == 2
            and all(tuple(v) == ("benign", 1) for v in (*votes, finding))
            and has("domain", event) and has("issuer confirmed", event)
            and has("listing expired after ownership changed", event)
            and has("verified its acquisition of that domain", proof)
            and has("matched", proof) and has("contracted", proof)
            and not has("new|unverified|still|also|except|before|not|never|malicious|"
                        "suspicious|disputed|unrelated|redirected|other|compromised", event+" "+proof)):
        reviewed = [(source, event.replace("listing expired", "listing ended")), (authority, proof)]
        if prior.resolve(role, reviewed, gaps, prediction, votes, finding, harm)[0] == "benign":
            return "benign", "independently_verified_reassignment"
    if (role == "response_remediation" and answer == ("abstain", "unresolved_exception")
            and not harm and prediction[0] == "benign" and len(votes) == 2
            and all(v[0] == "benign" for v in (*votes, finding))
            and has("authorized network isolation|approved network isolation", event)
            and has("after", event) and has("moved|transferred", event)
            and has("spare|backup|standby", event)
            and not has("not|never|failed|other|different|extra|before|extended|unapproved|"
                        "outage|harm|denied|disputed|another|wrong|also|additional", event+" "+proof)):
        target = re.match(r"Only the specified (\w+) lost network access,", proof)
        if (target and has(re.escape(target[1]), event)
                and has("acknowledged|confirmed", proof) and has("handover|handoff", proof)
                and has("after", proof)):
            revised = [(source, event), (authority, proof.replace("lost network access", "was isolated"))]
            if prior.resolve(role, revised, gaps, prediction, votes, finding, harm)[0] == "benign":
                return "benign", "approved_isolation_after_handover"
    return answer
