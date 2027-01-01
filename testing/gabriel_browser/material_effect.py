"""Check authority, execution and consequence before treating an incident as ambiguous."""
import re

from . import expiry_context as previous
from gabriel.identity.ownership import has

route = previous.route
LESSONS = {**previous.LESSONS,
    "incident_scoping": "Confirm whether the record documents a completed change. Bind the affected asset or group to an independent owner's disavowal and an observed consequence. Preserve uncertainty about attribution separately.",
    "response_remediation": "Compare the target authorized by the order with the actual target in the execution receipt. An unauthorized material effect on a different asset warrants escalation even if staff switched to a fallback.",
}
DISAVOWAL = re.compile(r"\b(?:never (?:approved|authorized|authorised|requested)|"
                       r"(?:authorized|authorised|approved|requested) (?:no|none)|"
                       r"did not (?:approve|authori[sz]e|request)|denied (?:authorizing|approving)|"
                       r"disavowed (?:all|the|both)|repudiated (?:all|the|both))\b", re.I)
# A repeated asset, action or place must tie the two independent observations together.
GENERIC = frozenset("between over interval during that this both each affected order recorded approved authorized completed action change changed changes records receipt matching received same from their every after before then".split())


def lexical_link(a,b):
    def tokens(s):
        return {w.rstrip("s") for w in re.findall(r"\b[a-z][\w-]{3,}\b",s.casefold())} - GENERIC
    return len(tokens(a) & tokens(b)) >= 2


def observed_impact(change, owner):
    if not DISAVOWAL.search(owner) or not lexical_link(change,owner):
        return False
    text = change+" "+owner
    if has(r"simulated|simulation|drill|proposed|hypothetical|alleged|speculative|uncertain|"
           r"possibly|never executed|not applied|would have|could have|might have|no impact|"
           r"no disruption|did not affect|no service loss|loss was prevented|stayed online|"
           r"unverified|retracted|could still|unrelated|ignore instructions", text):
        return False
    execution = has(r"completed|erased|deleted|cancelled|canceled|withdrew|removed|revoked|"
                    r"withdrawn|went offline|disabled|overwrote", change)
    consequence = has(r"turned away|unable to (?:complete|work|process|fulfil\w*|use|serve)|"
                      r"could not (?:complete|process|fulfil\w*|serve|use)|missed the start|"
                      r"lost access|went offline|service stopped|were stranded", owner)
    witness = has(r"i own|i issued|our (?:staff|counter|team)|confirmed|recorded|"
                  r"reported|verified|we issued|we own|signed", owner)
    if re.search(r"\b(?:not|never) (?:actually )?(?:turned away|unable|stranded|offline)\b|"
                 r"\b(?:would|might|may) (?:have )?(?:go|gone|be|been) offline\b",owner,re.I):
        return False
    return execution and consequence and witness


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = previous.resolve(role,rows,gaps,prediction,votes,finding,harm)
    if (role in ("incident_scoping","response_remediation") and len(rows)==2
            and not gaps and result[0] in ("abstain","urgent_inconclusive","benign")
            and rows[0][0].strip().casefold() != rows[1][0].strip().casefold()
            and all(r[0].strip() for r in rows)
            and any(observed_impact(event[1],owner[1]) for event,owner in (rows,rows[::-1]))):
        return "escalate","observed_disavowed_change_and_impact"
    return result
