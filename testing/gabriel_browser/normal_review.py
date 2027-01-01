"""Narrow second review of an abstention. Never override harm or a missing source."""
import re
from . import evidence_referee as prior
from gabriel.identity.legitimate_activity import LESSONS


def matches(pattern, text):
    return bool(re.search(r"\b(?:"+pattern+r")\b", text, re.I))


def explanation(role, text):
    if role == "threat_intelligence":
        return (matches(r"acquired|reassigned|transferred|registered|purchased",text)
                and matches(r"after|since|before contact|subsequently",text)
                and matches(r"verified|authenticated|validated|confirmed ownership",text)
                and matches(r"service|operator|certificate|endpoint|ownership",text))
    if role == "identity_access":
        return (matches(r"signed|approved|authori[sz]ed",text)
                and matches(r"renewal|extension|extended|renewed",text)
                and matches(r"before|prior to|in advance",text)
                and matches(r"alone|only|limited to|same permissions",text)
                and matches(r"(?:expired|ended|terminated|revoked) (?:on|at|as|by) (?:the )?(?:new|revised|agreed|scheduled|authorized|approved|renewed)",text))
    if role == "response_remediation":
        return (matches(r"worn|faulty|defective|malfunction\w*|failure|jammed|fault",text)
                and matches(r"(?:after|following) (?:the )?(?:repair|replacement|correction|fix|reconfiguration)",text)
                and matches(r"test|retest|replay|verification|inspection",text)
                and matches(r"confirmed|passed|verified|restored|succeeded",text))
    return False


def resolve(role,rows,gaps,prediction,votes,finding,harm):
    decision,reason=prior.resolve(rows,gaps,prediction,votes,finding,harm)
    if (role in LESSONS and decision=="benign" and matches(r"after expiry|past expiry|after expiration|still active|continued abuse|exceeded|outside the approved|unrelated|failed retest|failed verification|after the fact|not approved|not verified|not authorized|separate breach", " ".join(content for _,content in rows))):
        return "abstain","scope_conflict"
    if role not in LESSONS or harm or decision!="abstain" or gaps or prediction[0]!="benign":
        return decision,reason
    if (tuple(finding)!=("benign",1) or len(votes)!=2
            or any(v!="benign" for v,_ in votes)):
        return decision,reason
    text=" ".join(content for _,content in rows)
    # Permit only the two positively established uses of expiry. All other
    # missing evidence and contradictory indications continue to block relief.
    scrubbed=text
    if role=="threat_intelligence":
        scrubbed=re.sub(r"\bexpired (?:domain|registration)\b","registration",text,flags=re.I)
    if role=="identity_access":
        scrubbed=re.sub(r"\bexpired (?=(?:on|at|as|by) (?:the )?(?:new|revised|agreed|scheduled|authorized|approved|renewed)\b)","ended ",text,flags=re.I)
    if (prior.GAP.search(scrubbed) or prior.MISUSE.search(text) or prior.base.BLOCK.search(text)
            or matches(r"not|never|except|but|however|despite|unrelated|denied|failed|unsuccessful|still active|"
                       r"continued (?:access|abuse)|outside|exceeded|unapproved|revoked early|"
                       r"after expiry|past expiry|after expiration|bypassed|compromised|abuse|malicious|"
                       r"unresolved|suspicious|stolen|fabricated|inconsistent|exfiltrated|leaked|"
                       r"unconfirmed|unverified|unreliable|proposed|might|could|possible",text)):
        return decision,reason
    if explanation(role,rows[1][1]):
        return "benign","verified_"+role
    return decision,reason
