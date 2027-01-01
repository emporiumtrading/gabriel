"""Require both an authoritative explanation and a check against the event."""
from gabriel.identity.ownership import has
from gabriel.identity.ownership_context import rank
from . import authorization_review, ownership_review


def route(team, prediction, rows):
    return rank(authorization_review.route(team, prediction, rows), rows)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = ownership_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (harm or gaps or result[0] != "abstain" or prediction[0] != "benign"
            or len(votes) != 2 or any(tuple(v) != ("benign", 1) for v in votes)
            or finding[1] != 1 or finding[0] not in ("benign", "abstain")):
        return result
    event, proof = (text for _, text in rows)
    if has(r"never|not|no|failed|unverified|pending|disputed|except|unresolved|unconfirmed|"
           r"mismatch|unknown|unavailable|unapproved|unauthori[sz]ed|denied|unrelated|outside|"
           r"beyond|exceeded|overran|still offline|continued|ongoing|repeated|unexpected|"
           r"stolen|compromised|intruder|forged|ignored|but|however|different|partial|missing|"
           r"incomplete|alleged|possibly|proposed|ignore|unplanned|delayed|also affected", event+" "+proof):
        return result
    if (role == "response_remediation" and has(r"isolation|disconnect\w*|outage|lost network", event+" "+proof)
            and has(r"approved|authori[sz]ed|signed", proof)
            and has(r"verified|confirmed|validated", proof)
            and has(r"exact|matching|same|agreed", proof)
            and has(r"scope|devices?|room|hosts?|systems?|site|assets?", proof)
            and has(r"duration|window|interval|timing", proof)
            and has(r"restoration|restored|recovery|reconnected", proof)):
        return "benign", "scope_time_recovery_verified"
    if (role == "threat_intelligence" and finding[0] == "benign"
            and has(r"former|historical|old|previous|expired", event)
            and has(r"now belongs|reassigned|new owner|current owner|now operated", proof)
            and has(r"contracted|approved|verified|authori[sz]ed|trusted", proof)
            and has(r"signature|signed|authenticated|certificate", proof)
            and has(r"matches|matched|corresponds|consistent with", proof)
            and not has(r"malicious|abuse|fraud|suspicious|blocked|invalid|expired", proof)):
        return "benign", "current_ownership_and_use"
    return result
