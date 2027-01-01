"""Use the same two reviewers, and retain an evidence-bound decision record."""
from gabriel.identity.ownership import has, prefer
from . import authorization_review


def route(team, prediction, rows):
    return prefer(authorization_review.route(team, prediction, rows), rows)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    outcome, reason = authorization_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (outcome != "abstain" or harm or gaps or len(votes) != 2
            or tuple(finding) != ("benign", 1) or tuple(votes[0]) != ("benign", 1)):
        return outcome, reason
    first, proof = [text for _, text in rows]
    if has(r"missing|unverified|unknown|unresolved|unapproved|unauthori[sz]ed|lost|discarded|"
           r"failed|incomplete|however|but|except|pending|never|not|still affected|disputed|"
           r"suppressed|downgraded|lowered|ignored|unrelated|forged|malicious|tampered|different", first+" "+proof):
        return outcome, reason
    if (role == "alert_triage" and prediction[0] != "attack"
            and has(r"shared?|same|duplicate\w*", first)
            and has(r"identifier|number|reference|ticket|case|ID", first)
            and has(r"grouped|merged|consolidated|linked", proof)
            and has(r"original|existing", proof)
            and has(r"retained|preserved|unchanged|kept", proof)
            and has(r"priority|severity", proof)
            and not has(r"closed|removed|muted|delayed|hidden|overdue response|breach", proof)):
        return "benign", "grouped_priority_retained"
    if (role == "exposure_vulnerability" and prediction[0] == "benign" and tuple(votes[1]) == ("benign", 1)
            and has(r"firmware|software|patch|version|build|revision", first)
            and has(r"installed|deployed|running", proof)
            and has(r"verified|confirmed|validated|measured", proof)
            and has(r"outside (?:the )?(?:recall|affected|vulnerable)|excluded from (?:the )?advisory", proof)
            and not has(r"unsupported|proposed|planned|superseded|other device|outdated", proof)):
        return "benign", "installed_release_excluded"
    return outcome, reason
