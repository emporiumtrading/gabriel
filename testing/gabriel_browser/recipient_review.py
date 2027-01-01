"""Experimental distinction between account access and transfer destinations."""
from gabriel.identity.ownership import has
from . import closure_review


def route(team, prediction, rows):
    lead, peer = closure_review.route(team, prediction, rows)
    event, proof = (t for _,t in rows)
    if lead != "identity_access" or has(
            r"credentials?|privileges?|grant\w*|logon|login|signed in|password|impersonat\w*|"
            r"compromised account|stolen account|account takeover|access policy|authentication|session", event+" "+proof):
        return lead, peer
    if (peer == "cloud_supply_chain" and has(r"release|deployment|hosted application",rows[0][0]+" "+event)
            and has(r"change|changed|replaced|modified",event)
            and has(r"beneficiary|destination|payment routing",event)):
        return peer, lead
    if (peer == "threat_hunting" and has(r"utility|application|program|process|script",event)
            and has(r"unapproved|unusual|unknown|unexpected|unlisted",event)
            and has(r"to an? (?:external|outside|third.party) account",event)):
        return peer, lead
    return lead, peer


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    prior = closure_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (role != "alert_triage" or harm or gaps or prior[0] != "abstain"
            or prediction[0] != "benign" or len(votes) != 2 or tuple(votes[0]) != ("benign",1)
            or votes[1][0] != "benign" or finding[0] not in ("abstain","benign")):
        return prior
    event, proof = (t for _,t in rows)
    if (has(r"same transaction|same reference", event) and has(r"retry|retries", event)
            and has(r"approved|authori[sz]ed", proof)
            and has(r"settlement|reconciliation|ledger", proof)
            and has(r"single (?:credit|refund|debit|payment)", proof)
            and has(r"receipt amount|agreed amount|approved amount|matching amount", proof)
            and not has(r"unauthori[sz]ed|unapproved|not|no|never|different|second|additional|extra|also|"
                        r"unverified|disputed|missing|pending|partial|unresolved|other|mismatch|overpaid|"
                        r"however|except|but|forged|compromised|stolen|ignore|failed|unrelated|reversed",event+" "+proof)):
        return "benign","reconciled_retries"
    return prior
