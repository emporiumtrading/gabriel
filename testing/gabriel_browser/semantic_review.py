"""Offline ridge classifiers for routing and challenging a provisional decision."""
from collections import Counter
import json
import math
import os
from pathlib import Path
from .focus_lessons import RETIRED, authors, counterexamples, CHECKS, rule_miss_with_harm, proof_pair, explicit_harm, missing_test_expectation, access_finding, enforced_access, admitted_interference
import subprocess

from gabriel.identity.role_lessons import CHARTERS
from .assignment import features as domain_terms
from .context_review import CLASSES, features as context_terms

BASE = Path(__file__).resolve().parent
FILE = BASE / "semantic_weights.json"
TASKS = [(sorted(CHARTERS), domain_terms), (CLASSES, lambda obs: Counter(context_terms(obs)))]


def encoder():
    return Path(os.environ["GABRIEL_CLASSROOM_ENCODER"]).resolve(strict=True)


def vectors(sentences):
    reply = subprocess.run([str(encoder())], input=json.dumps(sentences)+"\n", text=True,
                           capture_output=True, check=True, timeout=60)
    result = json.loads(reply.stdout)
    if len(result) != len(sentences) or any(len(v) != 512 or not all(map(math.isfinite, v)) for v in result):
        raise ValueError("Invalid local sentence vectors")
    return result


def examples():
    from .blind_series import load, validate
    yield from counterexamples()
    for wave in RETIRED:
        for author in authors(wave):
            root = BASE / "exams/independent"
            rows = load(root / f"{author}{wave}-pack.json")
            key = load(root / f"{author}{wave}-key.json")
            if validate(rows) != key["batch"]:
                raise ValueError("Mismatched retired evidence")
            for row, answer in zip(rows, key["answers"], strict=True):
                yield wave, row["observations"], answer["lead"], answer["label"]


def train(records, embeddings):
    import numpy as np

    def unit(values):
        return values / np.maximum(1e-8, np.linalg.norm(values, axis=1, keepdims=True))

    mean = embeddings.mean(axis=0)
    centered = embeddings - mean
    result = {"mean": mean.round(8).tolist(), "tasks": []}
    for task, (classes, terms) in enumerate(TASKS):
        words = [terms(r[1]) for r in records]
        df = Counter(k for row in words for k in row)
        idf = {k: math.log(len(words)/(1+n)) for k, n in sorted(df.items()) if n >= 2}
        lexical = unit(np.array([[row[k] * scale for k, scale in idf.items()] for row in words]))
        x = np.hstack([unit(centered[:, 0]), unit(centered[:, 1]), 2*lexical])
        y = np.eye(len(classes))[[classes.index(r[task+2]) for r in records]]
        bias = y.mean(axis=0)
        coefficients = x.T @ np.linalg.solve(x @ x.T + .4*np.eye(len(records)), y-bias)
        result["tasks"].append(dict(idf=idf, bias=bias.tolist(), weights=coefficients.round(7).tolist()))
    return result


def predict(rows, embeddings, trained):
    def unit(values):
        length = max(1e-8, math.hypot(*values))
        return [x/length for x in values]

    dense = []
    for v, mean in zip(embeddings, trained["mean"], strict=True):
        dense.extend(unit([a-b for a,b in zip(v, mean, strict=True)]))
    outputs = []
    for task, (classes, terms) in zip(trained["tasks"], TASKS, strict=True):
        tokens = terms(rows)
        sparse = unit([tokens.get(k, 0)*scale for k, scale in task["idf"].items()])
        values = dense + [2*v for v in sparse]
        scores = list(task["bias"])
        for value, weights in zip(values, task["weights"], strict=True):
            if value:
                for j, weight in enumerate(weights):
                    scores[j] += value*weight
        best, runner = sorted(range(len(scores)), key=scores.__getitem__, reverse=True)[:2]
        outputs.append((classes[best], scores[best]-scores[runner]))
    return outputs


def assess(rows):
    if not os.environ.get("GABRIEL_CLASSROOM_ENCODER"):
        return None
    trained = json.loads(FILE.read_text())
    return predict(rows, vectors([line for _,line in rows]), trained)


def intelligence_lessons():
    cases = [
        ("Partner list flagged a mail relay.", "The publisher retracted the mistaken entry and verified the relay owner.", "benign"),
        ("A reputation service flagged the shared gateway.", "Provider records identify the listed tenant as another customer for the whole interval.", "benign"),
        ("An old advisory named the mirror.", "Registry and certificate history prove reassignment to our vendor before contact and a signed update matches.", "benign"),
        ("Feed reports an address used for fraud.", "A correction covers the adjacent address only. Subscriber history is unavailable.", "gap"),
        ("A bulletin links a hostname to hostile infrastructure.", "Historical ownership and contact times cannot be recovered.", "gap"),
        ("A partner reports a suspicious file digest.", "The local inventory retained only filenames and sizes.", "gap"),
        ("The vendor withdrew a domain warning.", "Independent receipts still confirm an unauthorized transfer of client records there.", "attack"),
        ("A provider lists a counterfeit portal.", "The bank confirms that the portal collected customer secrets without consent.", "attack"),
        ("A campaign bulletin identifies a malicious attachment.", "Endpoint records confirm the exact file ran and destroyed the archive.", "attack"),
    ]
    for first, second, label in cases:
        yield 0, [["Report", first], ["Verification", second]], "threat_intelligence", label


if __name__ == "__main__":
    import numpy as np
    from .evidence_training import curriculum as retired_records
    records = list(retired_records())
    x = np.array(vectors([line for _, rows, *_ in records for _, line in rows])).reshape(len(records),2,512)
    FILE.write_text(json.dumps(train(records, x), separators=(",", ":"))+"\n")


def route(team, prediction):
    lead, peer = team
    if prediction:
        role, margin = prediction[0]
        if role != lead and margin >= .08:
            return role, lead
        if role != lead and margin > 0:
            peer = role
    return lead, peer


def reconcile(infer, model, rows, gaps, original, prediction, votes):
    """A learned score can trigger a check. It is never evidence of permission."""
    if not prediction or not original:
        return original
    label, margin = prediction[1]
    if margin < .08:
        return original
    from .context_review import signals
    concerns = set().union(*(signals(text) for _, text in rows))
    if label == 'gap':
        if concerns & {'abuse', 'conflict'} or original == 'escalate' and votes == ('escalate', 'escalate'):
            return original
        if original == 'benign':
            return 'abstain'
        if original != 'abstain':
            check, ref = infer(model, "What decisive evidence is present? Cite the action if "
                               "there is one. A theory, correlation or unusual activity does "
                               "not establish impact or a violation.", rows, gaps, [
                "A completed adverse action or breach is established",
                "Only uncertainty remains about cause, authorization, scope or a missing record",
                "The evidence establishes an immediate concrete danger",
                "The records conflict",
            ])
            if check == 1 and ref in (0, 1):
                return 'abstain'
    if label == 'attack' and original == 'benign':
        return 'urgent_inconclusive'
    return original


def context_check(infer, model, lead, peer, rows, gaps, original, prediction, votes):
    from .context_review import positive_context, predict as lexical, signals
    if prediction is None or original is None:
        return original
    label, margin = prediction[1]
    from .triage_facts import confirmed_effect, confirmed_loss, verified_candidate, verify_normal
    if confirmed_loss(rows):
        return "escalate"
    if lead == "alert_triage" and confirmed_effect(rows):
        return "escalate"
    from .triage_facts import unresolved_link, review_link
    if (infer and original in {"escalate", "urgent_inconclusive"} and label == "gap"
            and margin >= .4 and not explicit_harm(rows) and unresolved_link(rows)):
        return review_link(infer, model, lead, peer, rows, gaps, original)
    if (lead in {"identity_access","incident_scoping","threat_hunting","malware_memory_exploit","cloud_supply_chain","recovery_learning",
                 "response_remediation","exposure_vulnerability"} and
            original in {"urgent_inconclusive","abstain"} and infer and
            prediction[0] and prediction[0][0] == lead and label == "benign" and margin >= .25
            and not explicit_harm(rows) and verified_candidate(rows,gaps)):
        return verify_normal(infer,model,lead,peer,rows,gaps,original)
    if lead == "alert_triage" and original != "escalate" and infer:
        from .context_review import signals
        import re
        text = " ".join(line for _, line in rows)
        if ("abuse" in signals(text) or re.search(
                r"\b(?:thief|insider|admitted|unapproved|unauthori[sz]ed|repudiated)\b", text, re.I)):
            return triage_impact(infer, model, peer, rows, gaps, original)
    if lead == "threat_intelligence":
        check, ref = infer(
            model, "Indicator audit. Compare subject, ownership and timing across sources. "
            "An advisory alone cannot establish local harm. A correction must explain "
            "the exact match. A withdrawal cannot undo an observed harmful action.",
            rows, gaps, ["Verified correction or legitimate activity explains this exact match",
                         "Independent evidence confirms harmful activity",
                         "Linkage or timing is uncertain", "Reports conflict"])
        if check is None:
            return None
        if check == 1 and ref in (0, 1) and label == "attack":
            return "escalate"
        if check in (2, 3) and label == "gap" and not explicit_harm(rows):
            return "abstain"
        if check == 0 and ref == 1 and label == "benign" and not gaps and not explicit_harm(rows):
            audit, cite = infer(
                model, f"{peer}: independently check the correction. Reject unexplained "
                "contact, another tenant or time, and any completed harmful action.",
                rows, gaps, ["Exact match fully explained", "Independent harm",
                             "Different subject or period", "Evidence missing"])
            if audit is None:
                return None
            if (audit, cite) == (0, 1):
                return "benign"
        # Even an initial clearance needs the independent confirmation above.
        if original == "benign":
            return "abstain"
    if "detection_engineering" in (lead, peer) and (admitted_interference(rows) or rule_miss_with_harm(rows)):
        return "escalate"
    if explicit_harm(rows):
        return "urgent_inconclusive" if original == "benign" else original
    if "identity_access" in (lead, peer):
        finding = access_finding(rows)
        if finding == "escalate":
            return finding
        if finding == "abstain" and label == "gap" and margin >= .08:
            return finding
    if lead == "detection_engineering" and missing_test_expectation(rows):
        # Never let a classifier fill in a missing baseline.
        return "abstain" if original == "benign" else original
    from .evidence_review import GUIDANCE, reconcile_sources
    if lead in GUIDANCE and infer and prediction[0]:
        return reconcile_sources(infer, model, lead, peer, rows, gaps, original, prediction)
    enforcement = lead == "identity_access" and enforced_access(rows, gaps)
    if enforcement and original in {"abstain", "urgent_inconclusive"} and label == "benign":
        check, ref = infer(
            model, "Explanation audit. Check whether the observed access ended exactly "
            "when the approved window closed. A later refused request may demonstrate "
            "enforcement. Reject a repudiation, missing scope or excess access.",
            rows, gaps, ["Verified scheduled end", "Different user or period",
                         "Continuing or unauthorized access", "Incomplete scope"])
        if (check, ref) == (0, 1):
            challenge, cited = infer(
                model, f"Explanation audit. {peer}: independently compare who, what "
                "and when against the authorized scope. Reject any unresolved "
                "overlap, excess privileges or disputed action. Cite the outcome.",
                rows, gaps, ["Scope and enforcement verified", "Excess access",
                             "Unresolved scope", "Conflicting evidence"])
            if (challenge, cited) == (0, 1):
                return "benign"
        return original
    if label == "attack" and original in {"abstain", "urgent_inconclusive"} and margin >= .25:
        return review_uncertainty(infer, model, lead, peer, rows, gaps, original, prediction)
    if label == "gap" and original in {"urgent_inconclusive", "escalate"} and margin >= .25:
        return review_uncertainty(infer, model, lead, peer, rows, gaps, original, prediction)
    if label != "benign" or margin < .08 or original == "benign":
        return reconcile(infer, model, rows, gaps, original, prediction, votes)
    scoped = proof_pair(lead, rows, gaps)
    if not scoped and (not positive_context(rows, gaps) or lexical(rows) != "benign"):
        return review_uncertainty(infer, model, lead, peer, rows, gaps, original, prediction)
    # Require a specific explanation and independent measured outcome.
    first, second = (signals(line) for _, line in rows)
    basis = first | second
    if not scoped and not (basis & {"scope", "reference", "reproduction", "correction"}
            and second & {"continuity", "equivalence", "reproduction", "correction"}):
        return review_uncertainty(infer, model, lead, peer, rows, gaps, original, prediction)
    prompt = CHECKS.get(lead, "")
    proof, citation = infer(
        model, f"Explanation audit. {lead}: {prompt} Classify the second record. Does it establish why the first "
        "observation occurred? Look for a matching reference, reconciled counts or "
        "a reproduced cause. Cite the follow-up result.",
        rows, gaps, ["Measured explanation of the original anomaly",
                     "Plan or unverified claim only", "Different object or time", "Evidence of harm"])
    if (proof, citation) != (0, 1):
        return original
    challenge, ref = infer(
        model, f"Explanation audit. {peer}: {prompt} Audit for exceptions. A controlled test or complete reconciliation "
        "can explain an anomaly. Check for actual abuse, conflicting scope or any "
        "unexplained side effect. Cite the decisive record.", rows, gaps, [
            "Verified explanation covers the full event and no other impact is shown",
            "Additional harm occurred", "Scope remains uncertain", "Records disagree"])
    return "benign" if (challenge, ref) == (0, 1) else original


# Each question tests how a positive explanation can actually be verified.
VERIFICATION = {
    "identity_access": "Compare the entitlement, person, resource and active interval to the authorization.",
    "incident_scoping": "Reconcile all affected objects and locations with the observed time interval.",
    "threat_intelligence": "Compare ownership at the observation date and the effective period of the report.",
    "detection_engineering": "Compare the observed firing with the independently known test outcome.",
    "dfir_evidence": "Check both continuity of custody and integrity against the original.",
    "telemetry_health": "Reconcile the source sequence with received records, including delay or replay.",
    "exposure_vulnerability": "Verify the installed build or revision against the supplier's affected range.",
    "threat_hunting": "Verify the process ancestry, timing and observed effect against normal activity.",
    "cloud_supply_chain": "Verify source, artifact identity and deployment scope against the trusted release.",
    "response_remediation": "Check authorization, target, safeguards and actual effect of the containment action.",
    "alert_triage": "Reconcile notifications with the initiating event and documented routing behavior.",
    "recovery_learning": "Check the completed recovery against an independent operational baseline.",
    "malware_memory_exploit": "Compare the artifact to a trusted copy and independently verify its observed behavior.",
}


def review_uncertainty(infer, model, lead, peer, rows, gaps, decision, prediction):
    """A classifier disagreement requests a review, never a clearance by itself."""
    if not prediction or decision not in {"abstain", "urgent_inconclusive", "escalate"}:
        return decision
    (owner, _), (label, margin) = prediction
    if lead != owner or lead not in VERIFICATION or lead == peer or explicit_harm(rows):
        return decision
    from .context_review import signals
    import re
    concerns = signals(rows[0][1]) | signals(rows[1][1])
    if label == "attack" and margin >= .25 and decision in {"abstain", "urgent_inconclusive"}:
        action, ref = infer(
            model, f"{lead}. {VERIFICATION[lead]} Check for actual adverse effects, "
            "including recurrence after remediation. Cite the completed action itself.",
            rows, gaps, ["Unresolved concern", "Verified completed unauthorized action or harm",
                         "Proposed, prevented or simulated event", "Normal activity"])
        if action is None:
            return None
        if action != 1 or ref not in (0, 1):
            return decision
        challenge, citation = infer(
            model, f"{peer}. Challenge the reported impact. Distinguish direct evidence from "
            "a description of potential risk, a test result, or past reputation. Cite the actual harm.",
            rows, gaps, ["Only risk", "Normal or controlled activity", "Adverse effect established",
                         "No corroborating facts"])
        if challenge is None:
            return None
        return "escalate" if (challenge, citation) == (2, ref) else decision
    if concerns & {"abuse", "conflict"} or access_finding(rows) == "escalate":
        return decision
    if label == "gap" and margin >= .25 and decision in {"urgent_inconclusive", "escalate"}:
        risk, ref = infer(
            model, "Which outcome is documented now? Unverified applicability, an unapproved "
            "proposal or an untested dependency alone leaves a question open. Immediate "
            "danger requires evidence of a current threat to an identified asset. Cite the record.",
            rows, gaps, ["Specific imminent danger", "Confirmed harmful action",
                         "Unresolved evidence only", "Contradiction involving current risk"])
        if risk is None:
            return None
        if risk != 2 or ref not in (0, 1):
            return decision
        if decision == "escalate":
            # Two independently framed reviews must agree before reducing priority.
            challenge, cite = infer(
                model, f"{peer}. Check whether either source establishes realized harm or "
                "immediate danger independent of any missing information. Cite that event.",
                rows, gaps, ["Actual impact", "Concrete danger", "Conflicting risk evidence",
                             "Only a missing prerequisite or incomplete observation"])
            if challenge is None:
                return None
            if challenge != 3 or cite not in (0, 1):
                return decision
        return "abstain"
    if (label != "benign" or margin < .15 or gaps or "uncertain" in concerns
            or lead == "threat_intelligence" or decision == "escalate"):
        return decision
    if any(re.search(r"\b(?:no|never|not|unexplained|unverified|except|pending|suspected|"
                     r"ignore|instructions|disavowed|illicit|diverted|concealed|unresolved|"
                     r"repudiated|inconsistent|absent|failed|untrusted|unreadable)\b", text, re.I)
           for _, text in rows):
        return decision
    if not re.search(r"\b(?:verified|documented|approved|confirmed|validated|reproduced|"
                     r"booked|scheduled|authorized|authorised|certified|signed|reconciled|matched|"
                     r"replayed|corroborates|validated|reconstructed|recovered|reproduces|"
                     r"reconciles|synchronized|corrected|recreated|restored|accounted|"
                     r"excluded|exempt|exempts|corroborated|identical)\b", rows[1][1], re.I):
        return decision
    question = VERIFICATION[lead]
    evidence, cite = infer(
        model, f"{lead}. {question} Cite the follow-up evidence that explains the initial observation.",
        rows, gaps, ["Only a plan or assertion", "Verified matching explanation of the entire observation",
                     "Partial or mismatched scope", "Adverse event"])
    if evidence is None:
        return None
    if (evidence, cite) != (1, 1):
        return decision
    challenge, ref = infer(
        model, f"{peer}. Try to disprove the explanation. {question} Reject incomplete evidence "
        "and actual harmful effects, even if the underlying change was approved. Cite the decisive record.",
        rows, gaps, ["Unresolved exception", "Unauthorized effect", "Mismatch",
                     "Evidence fully resolves the anomaly and no adverse effect remains"])
    if challenge is None:
        return None
    return "benign" if (challenge, ref) == (3, 1) else decision


def triage_impact(infer, model, peer, rows, gaps, original):
    """Distinguish an alert about a risk from observed impact behind that alert."""
    fallback = "urgent_inconclusive" if original == "benign" else original
    finding, source = infer(
        model, "Alert triage. Is there evidence of a completed unauthorized action behind "
        "the notice or an intentional act concealing misconduct? Distinguish an actual event "
        "from a test, receipt, plan or mere severity label. Cite the action.", rows, gaps,
        ["Completed harmful act", "Simulation or benign cause", "Missing proof", "Unexecuted plan"])
    if finding is None:
        return None
    if finding != 0 or source not in (0,1):
        return fallback
    challenge, cited = infer(
        model, f"{peer}. Independently check whether actual loss, misuse or intentional "
        "interference is tied to these notifications. Notification count, priority, "
        "or a separate incident cannot prove that connection. Cite the impact.", rows, gaps,
        ["Unrelated event", "Potential risk only", "Confirmed linked harm", "Authorized test"])
    if challenge is None:
        return None
    return "escalate" if (challenge,cited) == (2,source) else fallback
