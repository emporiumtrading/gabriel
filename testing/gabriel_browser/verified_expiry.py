"""Distinguish an enforced grant expiry from expiration of the evidence itself."""
import re
from gabriel.identity.ownership import has
from . import read_grant as previous, evidence_referee

route = previous.route
LESSONS = {**previous.LESSONS,
           "recovery_learning": "Distinguish a restore action from verified recovery. Compare all restored records to a trusted snapshot and check subsequent independent service validation."}
DAY = re.compile(r"\b\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\b", re.I)
TIME = re.compile(r"(?<![\w:])"+previous.CLOCK+r"(?![\w:])", re.I)
RISK = (r"not|never|without|disputed|wrong|earlier|later|after|before|instead|"
        r"following|outside|another|additional|extra|different|previous|next day|"
        r"except|but|despite|still|continued|retained|extended|modified|changed|also|"
        r"elevated|admin\w*|edit\w*|write|wrote|saved|export\w*|download\w*|"
        r"copied|sent|failed|reopened|reissued|revoked|denied|refused|unapproved|"
        r"overrun|exceeded|allowed again|issued again|unrelated|rejected|deleted|"
        r"new|additional|wrong|instead|alternate|extended|secret|privileged|sensitive|fake|stolen|mismatch|utc|gmt|[ap]m|overnight|yesterday|tomorrow|late|forged|altered|unconfirmed")


def verified(order, audit):
    text = order + " " + audit
    if (has(RISK, text) or evidence_referee.MISUSE.search(text)
            or evidence_referee.base.BLOCK.search(text)
            or [m[0].lower() for m in evidence_referee.GAP.finditer(text)] != ["expired"]
            or not has(r"approved|signed|authorized|authorised", order)
            or not has("read[- ]only|viewer", order)
            or not has("reader|read[- ]only|viewer", audit)):
        return False
    dates = [DAY.findall(s.lower()) for s in (order, audit)]
    times = [list(map(previous.minutes, TIME.findall(s))) for s in (order, audit)]
    if (dates[0] != dates[1] or len(dates[0]) > 1 or len(times[0]) != 2
            or times[0] != times[1] or times[0][0] >= times[0][1]):
        return False
    closure = re.search(r"\b(?:grant|permission|access|rights) expired (?:automatically )?at ("
                        +previous.CLOCK+r") (?:as scheduled|as planned|on schedule)[.]?$", audit, re.I)
    if not closure or previous.minutes(closure[1]) != times[0][1]:
        return False
    # Require an identifiable principal and a shared resource designation.
    subject = re.match(r"([\w-]+) (?:received|was granted|obtained) only ", audit)
    if not subject:
        return False
    actor = re.escape(subject[1])
    match = re.search(r"\b"+actor+r" (?:for |was approved for )?(?:read[- ]only|viewer) "
                      r"(?:access|rights) (?:to|on) (.+?) from ", order)
    if not match or not has("approved|signed|authori[sz]ed", order[:match.start()]):
        return False
    target = re.sub(r"^the ", "", match[1])
    prefix = audit[subject.end():].split(" at ", 1)[0].removeprefix("the ")
    # Use exact resource text or the same named asset plus a singular/plural form.
    resource = re.sub(r" (?:reader|viewer|read-only)(?: grant| rights| access)?$", "", prefix)
    words = resource.split()
    return (resource == target or (has("were excluded|was excluded", order) and len(words) >= 3 and any(w[0].isupper() for w in words)
            and target.startswith(" ".join(words[:-1])+" ")
            and words[-1].rstrip("s") == target.split()[-1].rstrip("s")
            and len(target.split()) == len(words)+1))


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = previous.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (role == "recovery_learning" and result == ("abstain", "open_question")
            and not harm and not gaps and len(votes) == 2 and prediction[0] == "benign"
            and all(v[0] == "benign" for v in (*votes, finding))
            and rows[0][0].strip().casefold() != rows[1][0].strip().casefold()):
        (_, recovery), (_, check) = rows
        text = recovery+" "+check
        if (has("approved|authorized", recovery) and has("restore|restoration|rebuild", recovery)
                and has("reconciled every|reconciled all", recovery)
                and has("trusted|independent", recovery) and has("snapshot|backup", recovery)
                and has("full match|complete match", recovery)
                and has("subsequent", check) and has("completed without another", check)
                and has("verified both|verified all", check) and has("successful", check)
                and has("playbook|runbook", check) and not evidence_referee.GAP.search(text)
                and not evidence_referee.MISUSE.search(text)
                and not has(r"not|never|except|partial|new|unapproved|failed|loss|missing|tampered|"
                            r"damaged|unresolved|however|but|invalid|despite|incorrect|forged|later|"
                            r"disputed|corrupt\w*|mismatch|unreconciled|altered|detected|again", text)):
            return "benign", "recovery_independently_rechecked"
    if (role != "identity_access" or result != ("abstain", "unresolved_exception")
            or prediction[0] != "benign" or harm or gaps or len(votes) != 2
            or any(v[0] != "benign" for v in (*votes, finding))
            or {v[1] for v in (*votes, finding)} != {0, 1}
            or rows[0][0].strip().casefold() == rows[1][0].strip().casefold()):
        return result
    if any(verified(a[1], b[1]) for a, b in (rows, rows[::-1])):
        return "benign", "scheduled_grant_ended"
    return result
