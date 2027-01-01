"""Re-evaluate a signed negative control while retaining independent scope checks."""
import re

from gabriel.identity.ownership import has
from . import effect_boundary as prior

route = prior.route
LESSONS = prior.LESSONS
NEGATIVE = re.compile(
    r"\b((?:none|zero matches|no matches) for (?:the )?(?:[\w-]+ ){0,4}"
    r"(?:(?:or|and) (?:the )?)?)unrelated ([\w-]+)(?=[.,;]|$)", re.I)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    original = prior.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (role != "detection_engineering" or original != ("abstain", "unverified_scope")
            or gaps or harm or prediction[0] != "benign" or len(votes) != 2
            or any(v[0] != "benign" for v in (*votes, finding))):
        return original
    (source, spec), (audit, report) = rows
    negative = NEGATIVE.search(report)
    if (not negative or source.casefold().strip() == audit.casefold().strip()
            or not has("same "+re.escape(negative[2]), spec)
            or not has("rule|detector", spec) or not has("zero matches|no match", spec)
            or not has("approved test|controlled replay", report)
            or not has("one match|positive match", report)
            or not has("matched the signed expectation|matched the approved specification", report)):
        return original
    # Only reinterpret the adjective inside the negative test result.
    # A separate uncertainty, instruction or adverse fact must still block clearance.
    clarified = NEGATIVE.sub(r"\1distinct \2", report, count=1)
    verdict = prior.resolve(role, [(source, spec), (audit, clarified)], gaps,
                            prediction, votes, finding, harm)
    return ("benign", "signed_negative_control") if verdict[0] == "benign" else original
