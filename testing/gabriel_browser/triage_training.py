"""Retired examples and alert contrasts. Hold out 37–38 for model selection."""
import json
from pathlib import Path
import sys
from .recovery_training import checked_pair, practice, compare, encode
from .semantic_review import FILE, train
from .blind_series import load, fingerprint, normalized

LESSONS = [
    ("The queue assigned a low priority to a group of payment alarms.",
     "All records match the approved sandbox reconciliation and the test ledger balances exactly.",
     "Only the queue summary survives. Settlement receipts are missing.",
     "The bank confirmed the unauthorized transfers settled despite the low priority."),
    ("Several critical pages were combined and routed to a digest.",
     "The routing audit verifies an authorized exercise with one simulated incident and the exact expected recipients.",
     "Only a truncated group key remains so source events cannot be reconciled.",
     "An unauthorized override prevented delivery to responders and the operator admitted concealing fraud."),
    ("Several notifications relate to one service interruption.",
     "The approved maintenance record covers every affected dependency. All service checks passed on schedule.",
     "The topology changed and the original dependency map is missing.",
     "The controller confirms that the unauthorized change actually disconnected the affected service."),
    ("A notification was marked duplicate and dropped from the urgent queue.",
     "The original was acknowledged and the retry carried the same identifier and identical payload.",
     "The original notice expired before comparison and delivery status is unknown.",
     "An insider falsely marked the alert as handled to conceal an unauthorized release. Recipients confirmed delivery."),
    ("Five records were suppressed by an exception policy.",
     "Signed change records confirm all five are planned negative controls. An independent positive signal reached the duty team.",
     "The owner field is empty and the source payloads are unavailable.",
     "The live exception was added without approval and prevented escalation of a confirmed compromise."),
    ("A batch of disclosure alerts was downgraded.",
     "All affected objects match the approved public release and the publication log reconciles every identifier.",
     "Only filenames remain and the authorization ledger cannot be located.",
     "The recipients confirmed receipt of restricted records without permission. The queue action did not stop delivery."),
    ("An analyst received repeated warnings about privileged access.",
     "The authorized recovery rehearsal covers every account and time window and the access audit matches exactly.",
     "Session linkage is missing. The warnings do not establish who acted.",
     "The owner denied the changes and immutable records confirm the intruder granted live administrative privileges."),
    ("An alert group closed automatically after a scheduled task.",
     "The operator reproduced the identical notification in the documented validation environment and verified no production effects.",
     "The original task settings are missing and the event body was truncated.",
     "Independent records confirm deliberate suppression of a real incident and actual destruction of protected data."),
]


def lessons():
    for first,*tails in LESSONS:
        for label,tail in zip(("benign","gap","attack"),tails,strict=True):
            yield 0,[["Queue",first],["Verification",tail]],"alert_triage",label


def samples():
    yield from practice()
    yield from checked_pair(33)
    yield from checked_pair(35)
    yield from lessons()


def fit(path):
    rows = list(samples())
    comparison = list(checked_pair(37))
    seen = {normalized(dict(observations=r)) for _,r,*_ in rows}
    if len(rows)!=1530 or len(comparison)!=78 or any(
            normalized(dict(observations=r)) in seen for _,r,*_ in comparison):
        raise ValueError("Unexpected practice or comparison set")
    weights = train(rows,encode(rows))
    features = encode(comparison)
    with path.open("x") as f:
        json.dump(weights,f,separators=(",",":"))
        f.write("\n")
    return dict(classifiers_only=True, practice=len(rows), candidate=fingerprint(path),
                original=compare(comparison,features,load(FILE)), updated=compare(comparison,features,weights))


if __name__ == "__main__":
    print(json.dumps(fit(Path(sys.argv[1])),indent=2))
