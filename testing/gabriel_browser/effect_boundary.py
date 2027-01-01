"""Cross-check event, authorization and detector outcomes in closed classroom cases."""
import re
from . import verified_expiry as prior, evidence_referee
from .authorization_review import NUMBERS
from .read_grant import minutes, CLOCK
from gabriel.identity.ownership import has

route = prior.route
LESSONS = {**prior.LESSONS,
           "alert_triage": "Compare event identity and payload with the original. Replayed delivery is not a new incident when the entire retry count reconciles and the original is resolved."}
COUNT = r"(?:[1-9][0-9]{0,4}|" + "|".join(NUMBERS) + ")"


def count(text):
    match = re.search(r"\b"+COUNT+r"\b", text.lower())
    if match:
        word = match[0]
        return int(word) if word.isdigit() else NUMBERS[word]
    return None


def redelivery(event, audit):
    expected = count(event)
    repeated = re.search(r"\b("+COUNT+r") (?:retries|redeliveries|replays)\b", audit, re.I)
    return bool(expected and repeated and expected == count(repeated[1])
                and has("alerts|notifications|pages", event)
                and has("same|identical", event)
                and has("all|every|each", audit) and count(audit) == expected
                and has("event id|event identifier", audit)
                and has("full payload|identical payload|same payload", audit)
                and has("resolved alert|closed incident|resolved incident", audit)
                and has("no new event|no new incident|no new alerts", audit)
                and not has("different|another|unresolved|suppressed|new evidence|reopened|deleted|dropped|altered|disabled|theft|breach|exfiltration|missing|separate|other|distinct|new activity", event+" "+audit))


def read_access(order, audit):
    times = [list(map(minutes, prior.TIME.findall(text))) for text in (order, audit)]
    if (len(times[0]) != 2 or len(times[1]) not in (2, 3)
            or times[0] != times[1][:2] or times[0][0] >= times[0][1]
            or prior.DAY.findall(order) != prior.DAY.findall(audit)
            or has("utc", order) != has("utc", audit)
            or has("gmt|overnight|next day|write|edit|extended|admin|still|instead|new|renewed", order+" "+audit)):
        return False
    if len(times[1]) == 3 and (times[1][2] <= times[1][1] or not re.search(
            r"denied (?:read|request|attempt|access) at "+CLOCK+r"[.]?$", audit, re.I)):
        return False
    grant = re.search(r"\b(?:authorized|approved) ([\w-]+(?: [\w-]+)?) to (?:read|view) only (?:the )?([\w -]+?) from ", order)
    if not grant or not has("automatic revocation at|expired at|expired automatically at", audit):
        return False
    actor, obj = grant.groups()
    return bool(re.match(re.escape(actor)+r" received read-only access to (?:the "
                         +re.escape(obj)+r"|that "+re.escape(obj.split()[-1])+r") at ", audit))


def passing_controls(spec, replay):
    return (has("rule|detector", spec) and has("distinct|unique", spec)
            and has("must ignore|must exclude", spec)
            and has("copies|duplicates|retries", spec)
            and has("controlled replay|test run|simulation", replay)
            and has("no alert for the (?:copies|duplicates|retries)", replay)
            and has("exactly one expected alert", replay)
            and has("distinct|unique", replay) and has("crossed the threshold|exceeded the threshold", replay)
            and not has("live|production|invalid|other|missing|wrong|suppressed", replay))


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = prior.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (result[0] != "abstain" or harm or gaps or len(votes) != 2
            or prediction[0] != "benign" or finding[0] != "benign"
            or rows[0][0].strip().casefold() == rows[1][0].strip().casefold()):
        return result
    text = " ".join(s for _, s in rows)
    if role == "detection_engineering":
        # Exclude only a bounded duplicate-count clause from the injection guard.
        text = re.sub(r"\bmust ignore "+COUNT+r" (?:print )?(?:copies|duplicates) of (?:one|a) [a-z]+[.]",
                      "must exclude duplicate inputs.", text, flags=re.I)
    if (evidence_referee.MISUSE.search(text) or evidence_referee.base.BLOCK.search(text)
            or has(r"not|never|unverified|unknown|failed|additional|also|but|tamper\w*|"
                   r"modified|forged|lost evidence|incorrect|corrupt\w*|malicious|ignore instructions|"
                   r"however|except|despite|mismatch|unauthorized|broken|unresolved|disputed|"
                   r"compromised|subsequent success|outside|loss|harm|stolen|partial\w*", text)):
        return result
    for (_, first), (_, second) in (rows, rows[::-1]):
        if (role == "alert_triage" and result[1] == "unresolved_exception"
                and any(v[0] == "benign" for v in votes) and redelivery(first, second)):
            return "benign", "reconciled_delivery_retries"
        if not all(v[0] == "benign" for v in votes):
            continue
        if (role == "identity_access" and result[1] in ("open_question", "unverified_scope")
                and read_access(first, second)):
            return "benign", "confirmed_revocation"
        if role == "detection_engineering" and result[1] == "open_question" and passing_controls(first, second):
            return "benign", "positive_and_negative_controls"
    return result
