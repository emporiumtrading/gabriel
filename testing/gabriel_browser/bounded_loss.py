"""Do not let an intact comparison group erase corroborated destruction."""
import re

from . import lead_review
from .lead_review import route
from gabriel.identity.ownership import has


def corroborated_damage(rows):
    (source, event), (other, proof) = rows
    if source.strip().casefold() == other.strip().casefold():
        return False
    if has(r"drill|exercise|simulat\w*|synthetic|training|test|rehearsal|mock|fictional|"
           r"hypothe\w*|rumou?r|alleg\w*|unconfirmed|suspect\w*|might|could|would|may|"
           r"if|attempt\w*|planned|prevented|blocked|failed|denied|disputed|not|never|"
           r"false|fabricated|unrelated|mistaken|retracted|disproved|ignore|instructions",
           " ".join([source,event,other,proof])):
        return False
    loss = re.search(r"\b(?:replaced|overwrote) ([1-9]\d{0,7}) [^.!?;]{1,140}?"
                     r"\bwith (?:a |an )?(?:ransom (?:note|demand|message)|extortion demand)\b", event, re.I)
    if not loss:
        return False
    # Equal counts alone could refer to unrelated work. Bind the same
    # named actor to both the destructive action and the audit record.
    actor = re.search(r"([a-zA-Z][a-zA-Z0-9_-]{2,35}) +$", event[:loss.start()])
    if not actor or actor[1].lower() in {"was", "were", "has", "have", "had", "they"}:
        return False
    return has(loss[1]+r" (?:changes|replacements|overwrites) (?:trace to|were traced to) "
               r"(?:the )?"+re.escape(actor[1]), proof)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    outcome = lead_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (outcome[0] == "abstain" and finding[0] == "escalate"
            and any(v[0] == "escalate" for v in votes) and corroborated_damage(rows)):
        return "escalate", "corroborated_destruction"
    return outcome
