"""Experimental verification of the actual scope and outcome of authorized changes."""
from gabriel.identity.ownership import has
from . import grant_exam


def route(team, prediction, rows):
    lead, peer = grant_exam.route(team, prediction, rows)
    signal, proof = [text for _, text in rows]
    if (set((lead,peer)) == {"incident_scoping","identity_access"}
            and has(r"granted|received|entitled|assigned", signal)
            and has(r"access|permission|rights", signal)
            and has(r"expired|ended|revoked", proof)
            and not has(r"other sites|spread|multiple|affected systems|also reached", signal+" "+proof)):
        return "identity_access","incident_scoping"
    return lead, peer


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = grant_exam.resolve(role,rows,gaps,prediction,votes,finding,harm)
    if (result[0] != "abstain" or gaps or harm or prediction[0] != "benign"
            or len(votes) != 2 or any(v[0] != "benign" for v in votes)
            or finding[0] not in ("benign","abstain")):
        return result
    event, proof = [text for _,text in rows]
    if (has(r"missing|unknown|unverified|unavailable|pending|failed|unresolved|not|never|"
            r"incomplete|other than|disputed|suspected|might|could|possible|unconfirmed", proof)
            or has(r"beyond|unapproved|unauthori[sz]ed|outside scope|overran|extended|renewed|"
                   r"still active|forged|tamper\w*|stolen|ignore|except|however|but|different|"
                   r"compromised|malicious|also affected|continued|after expiry|unrelated|additional|"
                   r"exceeded|reused|denied|exfiltrat\w*|bypassed|unexpected", event+" "+proof)):
        return result
    if (role == "exposure_vulnerability" and all(v[1]==1 for v in votes)
            and has(r"manufacturer|vendor", rows[1][0])
            and has(r"certificate|attestation", rows[1][0])
            and has(r"all|every", proof) and has(r"approved|verified", proof)
            and has(r"outside the affected (?:serial|version|revision|build) range",proof)):
        return "benign","documented_fleet_exclusion"
    if finding[0] != "benign":
        return result
    if (role == "identity_access" and has(r"read.only|limited|temporary",event)
            and has(r"granted|approved|assigned",event)
            and has(r"viewed only|accessed only",proof)
            and has(r"account and session",proof)
            and has(r"expired at the (?:approved|authori[sz]ed|scheduled) (?:cutoff|deadline|time)",proof)):
        import re
        # Require a shared resource term immediately before the collection type.
        resource = re.search(r"\b([a-z]{4,}) (?:collection|archive|directory|repository)\b", event, re.I)
        if resource and has(r"only (?:the )?"+resource[1],proof):
            return "benign","resource_and_session_verified"
    if finding[1] != 1 or not any(v[1] == 1 for v in votes):
        return result
    if (role == "incident_scoping" and has(r"interruption|outage|lost access",event)
            and has(r"confirmed|verified",proof) and has(r"matched the approved",proof)
            and has(r"affected (?:sites|systems|branches|locations|users)",proof)
            and has(r"times|duration|window",proof) and has(r"exactly|precisely",proof)):
        return "benign","verified_extent_and_time"
    if (role == "recovery_learning" and has(r"prior|previous|earlier",event)
            and has(r"approved",event) and has(r"repeat|retest",rows[1][0])
            and has(r"all restored",proof) and has(r"retained|preserved",proof)
            and has(r"passed (?:operator|owner|user|independent) review",proof)):
        import re
        lost = re.search(r"\bmissing ([a-z]+ [a-z]+)\b",event,re.I)
        if lost and has(lost[1],proof):
            return "benign","independent_retest"
    return result
