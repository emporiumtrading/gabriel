"""Check the evidence independently of who was initially assigned."""
from . import exercise_review
from .normal_review import matches as has


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    event, proof = [t for _, t in rows]
    text = event + " " + proof
    outcome, reason = exercise_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if harm or outcome == "escalate":
        return outcome, reason
    # Apply coverage checks even when the lead is a different specialist.
    if (outcome == "benign" and has(r"detector|rule|alert|trigger|correlation", text)
            and has(r"threshold|interval|boundary|condition|trigger|window|limit", text)
            and has(r"untested|never (?:reached|tested|exercised|crossed)|none (?:exercise|reach|cover)\w*|"
                    r"no (?:fixture|example|test|sample)\w* (?:exercise|reach|cover|cross)\w*|"
                    r"not (?:covered|tested|exercised)|only (?:below|under)", text)):
        return "abstain", "untested_condition"
    if (not gaps and len(votes) == 2 and all(tuple(v) == ("escalate", 1) for v in [*votes, finding])
            and has(r"process|memory|executable|runtime", event)
            and has(r"altered|rewrote|modified|corrupted|overwrote", event)
            and has(r"confirmed (?:\w+ ){0,3}(?:implant|malware|trojan)", proof)
            and not has(r"not confirmed|no confirmed|simulated|simulation|exercise|unconfirmed|false positive|"
                        r"unrelated|different host|hypothetical|suspected|unable to confirm", text)):
        return "escalate", "corroborated_tampering"
    return outcome, reason
