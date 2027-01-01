"""Distinguish expired evidence from an observed event inside an authorization interval."""
import re
from . import owner_impact as prior
from gabriel.identity.ownership import has

route = prior.route
LESSONS = prior.LESSONS
# The unit of replacement is a complete, positively stated temporal relation.
ADVISORY = re.compile(r"(?P<subject>\b(?:the )?(?:listing|indicator|bulletin|advisory))"
                      r"(?P<detail>[^.!?;]{0,75}?)\bexpired before (?:this|the current) "
                      r"(?:watch|session|transfer|request|connection|check)\b", re.I)
ACCESS = re.compile(r"\b(?P<finished>closed|ended|signed out|logged off|finished|completed) before "
                    r"(?:the |its )?(?P<grant>entitlement|grant|authorization|approval|permission) expired\b", re.I)
CONTRA = re.compile(r"\b(?:not|no|never|might|if|unverified|missing|incomplete|stolen|unknown|"
                    r"misuse|denied|reissued|revoked|extended|different|conflict\w*|"
                    r"another|other|also|unauthori[sz]ed|unapproved|failed|outside|"
                    r"unexpected|exception|disputed|unrelated|unconfirmed|ignore|instructions|"
                    r"compromised|altered|forged|suspected|renewed|beyond|after)\b", re.I)


def verified_interval(role, event, review):
    if CONTRA.search(event+" "+review):
        return None
    if role == "identity_access":
        if (not has("approved|authorized|authorised", event)
                or not has("account|user|identity", event) or not has("temporary|limited", event)
                or not has("assigned factor|verified identity|registered factor", review)
                or not has("scheduled read|approved read|permitted read", review)):
            return None
        changed, count = ACCESS.subn(r"\g<finished> within the authorized interval", review)
        if count == 1:
            return event, changed
    if (role == "threat_intelligence" and has("previous|former|past", event)
            and has("confirmed|verified", review) and has("current", review)
            and has("lease|ownership|registration", review) and has("matched|reconciled", review)
            and has("scheduled|approved|contracted", review)):
        changed, count = ADVISORY.subn(r"\g<subject>\g<detail>was historical at observation", event)
        if count == 1:
            return changed, review
    return None


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    outcome = prior.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (outcome != ("abstain","unresolved_exception") or harm or gaps or prediction[0] != "benign"
            or len(votes) != 2 or any(v[0] != "benign" for v in (*votes, finding))
            or rows[0][0].strip().casefold() == rows[1][0].strip().casefold()):
        return outcome
    for i in range(2):
        clarified = verified_interval(role, rows[i][1], rows[1-i][1])
        if clarified:
            new = list(rows)
            new[i] = (rows[i][0],clarified[0])
            new[1-i] = (rows[1-i][0],clarified[1])
            if prior.resolve(role, new, gaps, prediction, votes, finding, harm)[0] == "benign":
                return "benign", "expiry_verified_in_context"
    return outcome
