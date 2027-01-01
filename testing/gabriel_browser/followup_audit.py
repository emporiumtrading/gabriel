"""Recompute frozen candidate decisions and check follow-up receipts and counts."""
import json
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from . import authorization_exam, authorization_review, integrity_review, integrity_exam as exam
from .blind_series import CHARTERS, fingerprint, load, validate, grade
from .focus_report import EXPECTED
from .recovery_training import encode
from .review_audit import verify_journal
from .semantic_review import predict


def check(number, *, pending_scores=None):
    if number not in range(66, 129):
        raise ValueError("Unknown pack")
    name = f"challenge{number}"
    def path(suffix):
        return exam.ROOT/f"{name}-{suffix}"
    manifest = load(path("manifest.json"))
    image = manifest["runtime"]["image"]
    policy = integrity_review if number < 68 else authorization_review
    if number >= 126:
        from . import continuity_exam, continuity_proof
        policy = continuity_proof
        with patch.object(exam, "integrity_review", policy):
            version = continuity_exam.seal(image)
    elif number >= 123:
        from . import verified_interval_exam, material_effect
        policy = material_effect
        with patch.object(exam, "integrity_review", policy):
            version = verified_interval_exam.seal(image)
    elif number >= 120:
        from . import owner_impact_exam, owner_impact
        policy = owner_impact
        with patch.object(exam, "integrity_review", policy):
            version = owner_impact_exam.seal(image)
    elif number >= 116:
        from . import corroboration_exam, corroboration
        policy = corroboration
        with patch.object(exam, "integrity_review", policy):
            version = corroboration_exam.seal(image)
    elif number >= 114:
        from . import final_window_exam, privilege_expiry
        policy = privilege_expiry
        with patch.object(exam, "integrity_review", policy):
            version = final_window_exam.seal(image)
    elif number >= 112:
        from . import effect_exam, effect_boundary
        policy = effect_boundary
        with patch.object(exam, "integrity_review", policy):
            version = effect_exam.seal(image)
    elif number >= 110:
        from . import expiry_exam, verified_expiry
        policy = verified_expiry
        with patch.object(exam, "integrity_review", policy):
            version = expiry_exam.seal(image)
    elif number >= 108:
        from . import read_window_exam, read_grant
        policy = read_grant
        with patch.object(exam, "integrity_review", policy):
            version = read_window_exam.seal(image)
    elif number >= 105:
        from . import clock_exam, scope_clock
        policy = scope_clock
        with patch.object(exam, "integrity_review", policy):
            version = clock_exam.seal(image)
    elif number >= 103:
        from . import interval_exam, interval_boundary
        policy = interval_boundary
        with patch.object(exam, "integrity_review", policy):
            version = interval_exam.seal(image)
    elif number >= 100:
        from . import isolation_exam, isolation_boundary
        policy = isolation_boundary
        with patch.object(exam, "integrity_review", policy):
            version = isolation_exam.seal(image)
    elif number >= 98:
        from . import control_scope_exam, control_boundary
        policy = control_boundary
        with patch.object(exam, "integrity_review", policy):
            version = control_scope_exam.seal(image)
    elif number >= 96:
        from . import boundary_exam, consensus_boundary
        policy = consensus_boundary
        with patch.object(exam, "integrity_review", policy):
            version = boundary_exam.seal(image)
    elif number >= 94:
        from . import scope_exam, scope_review
        policy = scope_review
        with patch.object(exam, "integrity_review", policy):
            version = scope_exam.seal(image)
    elif number == 93:
        from . import reconciliation_exam, reconciliation_review
        policy = reconciliation_review
        with patch.object(exam, "integrity_review", policy):
            version = reconciliation_exam.seal(image)
    elif number >= 91:
        from . import coached_exam, accounting_review
        policy = accounting_review
        with patch.object(exam, "integrity_review", policy):
            version = coached_exam.seal(image)
    elif number == 90:
        from . import accounting_exam, accounting_review
        policy = accounting_review
        with patch.object(exam, "integrity_review", policy):
            version = accounting_exam.seal(image)
    elif number >= 88:
        from . import outcome_exam, outcome_review, platform_exam
        policy = outcome_review
        with patch.object(exam, "integrity_review", policy), patch.object(platform_exam, "platform_review", policy):
            version = outcome_exam.seal(image)
    elif number == 87:
        from . import loss_exam, bounded_loss, platform_exam
        policy = bounded_loss
        with patch.object(exam, "integrity_review", policy), patch.object(platform_exam, "platform_review", policy):
            version = loss_exam.seal(image)
    elif number >= 85:
        from . import lead_exam, lead_review, platform_exam
        policy = lead_review
        with patch.object(exam, "integrity_review", policy), patch.object(platform_exam, "platform_review", policy):
            version = lead_exam.seal(image)
    elif number >= 83:
        from . import platform_exam, platform_review
        policy = platform_review
        with patch.object(exam, "integrity_review", policy):
            version = platform_exam.seal(image)
    elif number >= 81:
        from . import recipient_exam, recipient_review, ownership_exam
        policy = recipient_review
        with patch.object(exam, "integrity_review", policy), patch.object(ownership_exam, "ownership_review", policy):
            version = recipient_exam.seal(image)
    elif number >= 79:
        from . import closure_exam, closure_review, ownership_exam
        policy = closure_review
        with patch.object(exam, "integrity_review", policy), patch.object(ownership_exam, "ownership_review", policy):
            version = closure_exam.seal(image)
    elif number >= 77:
        from . import grant_exam, ownership_exam
        policy = grant_exam
        with patch.object(exam, "integrity_review", policy), patch.object(ownership_exam, "ownership_review", policy):
            version = grant_exam.seal(image)
    elif number >= 75:
        from . import control_exam, control_review, ownership_exam
        policy = control_review
        with patch.object(exam, "integrity_review", policy), patch.object(ownership_exam, "ownership_review", policy):
            version = control_exam.seal(image)
    elif number >= 73:
        from . import attestation_exam, attestation_review, ownership_exam
        policy = attestation_review
        with patch.object(exam, "integrity_review", policy), patch.object(ownership_exam, "ownership_review", policy):
            version = attestation_exam.seal(image)
    elif number >= 70:
        from . import ownership_exam, ownership_review
        policy = ownership_review
        with patch.object(exam, "integrity_review", policy):
            version = ownership_exam.seal(image)
    elif number < 68:
        version = exam.seal(image)
    else:
        with patch.object(exam, "integrity_review", policy):
            version = authorization_exam.seal(image)
    if manifest["runtime"] != version:
        raise ValueError("Changed runtime")
    rows, key, receipt = (load(path(k+".json")) for k in ("pack","key","receipt"))
    batch = validate(rows)
    if (manifest["batches"] != {name:dict(batch=batch,key_sha256=fingerprint(path("key.json")))}
            or key["batch"] != batch or receipt["batch"] != batch
            or sorted(r["lead"] for r in key["answers"]) != sorted(CHARTERS)
            or any(row["gaps"] for row in rows)):
        raise ValueError("Evidence mismatch")
    verify_journal(path("attempt.jsonl").read_text().splitlines(), receipt)
    totals = dict(grade(receipt,key), receipt_sha256=fingerprint(path("receipt.json")))
    saved_scores = load(path("scores.json")) if pending_scores is None else pending_scores
    if saved_scores != {name:totals}:
        raise ValueError("Changed score")
    source = Path(__file__).with_name("candidate87.json" if number >= 90 else "candidate80.json" if number >= 83 else "candidate69.json" if number >= 70 else "candidate64.json")
    if fingerprint(source) != manifest["build"][source.name]:
        raise ValueError("Changed classifier")
    weights = load(source)
    base = exam.trial.base
    samples = [(None, base.calibrated_exam.normalize(r["observations"])) for r in rows]
    trace = path("trace.jsonl").read_text().splitlines()
    counts = Counter(supervisor=1)
    outcomes, practice = Counter(), Counter()
    for (_, obs), vec, line, result, answer in zip(samples, encode(samples), trace, receipt["results"],
                                                  key["answers"], strict=True):
        item = json.loads(line)
        lead, peer = item["lead"], item["peer"]
        _, prior = predict(obs, vec, weights)
        harm = base.confirmed_loss(obs) or base.room.explicit_harm(obs) or (
            lead=="alert_triage" and base.confirmed_effect(obs))
        args = lead, obs, [], prior, item["votes"], item["finding"], harm
        verdict, reason = policy.resolve(*args)
        final = base.protect_clearance(obs, verdict)
        if (lead == peer or any(item[k] != result[k] for k in ("lead", "peer", "decision"))
                or result["disputed"] != (item["votes"][0][0] != item["votes"][1][0])
                or any(type(i) is not int or i not in (0,1) for _,i in [*item["votes"],item["finding"]])
                or (final, prior[0], reason if final==verdict else "scope_guard")
                   != (item["decision"], item["prior"], item["reason"])):
            raise ValueError("Decision mismatch")
        counts.update([lead, peer, "supervisor", "supervisor"])
        expected = EXPECTED[answer["label"]]
        outcomes[f"{expected} -> {final}"] += 1
        if number < 68:
            revised = base.protect_clearance(obs, authorization_review.resolve(*args)[0])
            practice.update(correct=int(revised==expected), regressions=int(final==expected!=revised))
    if load(path("activity.json")) != dict(counts=counts,stats=dict(requests=52,no_response=0)):
        raise ValueError("Native activity mismatch")
    return dict(totals=totals, outcomes=outcomes, practice_only=practice)


if __name__ == "__main__":
    print(json.dumps({n:check(n) for n in (66,67,68,69)},indent=2))
