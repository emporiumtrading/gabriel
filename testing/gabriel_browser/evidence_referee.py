"""Evidence precedence candidate. Only for synthetic reviews."""
import re
from . import calibrated_exam as base
from .calibrated_exam import resolve as prior_review

# An actual effect and evidence of misconduct must occur in the same
# observation. Do not promote speculative, negated or prevented events.
MISUSE = re.compile(r"\b(?:deliberate falsification|counterfeit|without (?:permission|authorization|consent)|"
                    r"unauthori[sz]ed|confirmed abuse|illicit|prohibited|fraudulent|deliberately falsified)\b",re.I)
EFFECT = re.compile(r"\b(?:applied|reached|delivered|acquired|confirmed|confirms|changed|transferred|"
                    r"replaced|copied|diverted|deleted|sent|received|exported|published|executed)\b",re.I)
LIMIT = re.compile(r"\b(?:attempted|prevented|denied|simulated|hypothetical|might|could|blocked|"
                   r"no (?:such )?(?:unauthorized|transfer|effect|action|evidence)|not (?:executed|sent|delivered|confirmed)|"
                   r"unconfirmed|suspected|if|alleged|ignore|instructions)\b",re.I)
RESOLUTION = re.compile(r"\b(?:reproduced|reconciled|uninterrupted|corroborated|verified|validated|"
                        r"corrected|independent|approved|documented|authorized|signed|"
                        r"each|every|all|original|identical|exactly|matched)\b",re.I)
SCOPE = re.compile(r"\b(?:every|all|each|only|alone|same|no further|unchanged|original|"
                   r"uninterrupted|matched|verified|stopped|restored|identical|reproduced|"
                   r"corrected|reconciled|complete|returned|accounted)\b",re.I)
GAP = re.compile(r"\b(?:lost|missing|unverified|pending|cannot|unknown|unavailable|unresolved|"
                 r"incomplete|expired|uncertain|ignore|instructions)\b",re.I)


def resolve(rows,gaps,prior,votes,finding,harm):
    fact,ref=finding
    text=rows[ref][1]
    if harm:
        return "escalate","confirmed_effect"
    if (fact=="escalate" and any(v=="escalate" for v,_ in votes)
            and MISUSE.search(text) and EFFECT.search(text) and not LIMIT.search(text)):
        return "escalate","witnessed_misuse"
    final,reason=prior_review(rows,gaps,prior,votes,finding,False)
    evidence = " ".join(text for _,text in rows)
    if final=="benign" and (MISUSE.search(evidence) or GAP.search(evidence)):
        return "abstain","unresolved_exception"
    if final=="escalate" and fact=="abstain" and GAP.search(text) and not MISUSE.search(evidence):
        return "abstain","missing_attribution"
    if (fact=="benign" and ref==1 and not gaps and all(v=="benign" for v,_ in votes)
            and not MISUSE.search(evidence) and not GAP.search(text)
            and not base.BLOCK.search(evidence) and RESOLUTION.search(text) and SCOPE.search(text)):
        return "benign","matched_resolution"
    return final,reason
