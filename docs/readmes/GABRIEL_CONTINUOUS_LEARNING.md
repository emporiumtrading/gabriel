# Safe continuous learning for specialist classifiers and routing

Gabriel can keep learning from reviewed investigations. The loop updates only the local specialist classifiers and routing preferences. Hermes weights, foundation-model weights, and production routing stay unchanged until a person promotes a qualified candidate.

This mechanism does not graduate the specialists. Promotion still needs a fresh frozen holdout, the documented qualification bar, and explicit human approval. See [GABRIEL_OFFLINE_QUALIFICATION_130.md](GABRIEL_OFFLINE_QUALIFICATION_130.md) and [GABRIEL_LEARNING_GOAL.md](GABRIEL_LEARNING_GOAL.md).

## Loop

1. An analyst reviews a case. Unreviewed model output is rejected.
2. Admission records provenance: case, reviewer, review time, and source digest.
3. Poisoning checks quarantine suspicious examples. Quarantined rows never train.
4. Forgetting removes an example. The next retrain uses the remaining admitted set.
5. Retraining runs locally and writes a versioned candidate. The candidate is inactive.
6. Qualification scores that candidate and the current production model on one fresh, sealed holdout. The holdout is then spent.
7. A person must acknowledge promotion. There is no automatic switch.
8. One previous production version remains available for rollback.

Routing retrains with the existing reviewed-preference rules in `gabriel/identity/route_learning.py`. Classifier retraining uses the offline ridge trainer when the classroom tools are present. Both paths refuse network providers and do not export telemetry.

## Admission and forgetting

A training example must be an approved review with `acknowledged: true`, verified content integrity, a distinct reviewer, and a matching source digest. Performance-test cases are excluded. Self-review is rejected for training even though reviewed memory can record it.

Every admitted example keeps `case_id`, `reviewer_id`, `reviewed_at`, and `source`. `forget` deletes the encrypted example, writes a tombstone, marks existing candidates stale, and requires a new retrain before promotion.

## Threat model

The loop assumes a local operator, a private store, and analysts who can be mistaken or compromised. It does not assume that a model, a single reviewer, or a single source is honest.

| Threat | Control |
| --- | --- |
| Unreviewed model output becomes a label | Origin must be a reviewed case. Proposed or unacknowledged rows are rejected. |
| One reviewer or source floods the corpus | Per-reviewer and per-source caps. A reviewer may seed a small corpus, then cannot dominate it. |
| One case is copied until it outweighs the rest | One admitted example per case and kind. Conflicting labels are quarantined. |
| Harmful observations are labelled benign | Harm or gap language with a benign label is quarantined. A forgotten attack or gap case cannot return as benign on one or two approvals. |
| Odd or truncated observations | Empty, tiny, huge, and length-outlier observations are rejected or quarantined. |
| Holdout answers leak into training | Qualification requires a sealed fresh holdout, rejects overlap with training cases, and refuses a second scoring of the same holdout. Candidate and production scores must cover the same nonempty holdout population. |
| A weaker candidate replaces production | Unsafe clearances must be zero and no worse than production. Joint accuracy must not fall. Missing responses block qualification. Promotion also requires that the candidate was qualified against the production version currently deployed. |
| Silent promotion or irreversible switch | Promotion and rollback both need explicit acknowledgement. One-step rollback restores the previous production pointer. |
| Tampered weights or examples | Artifacts are AES-GCM sealed with a private key, bound to the object name, and refused if the ciphertext or canonical payload changes. |
| Training data or scores leave the installation | Retraining is local. The loop makes no provider calls and writes no telemetry export. |
| Lost history of who changed production | Promotion, rollback, admission, quarantine, and forgetting append to a hash-chained audit trail. |

These controls reduce poisoning and accidental regression. They do not replace independent analyst review, a Mac-generated fresh holdout, or the remaining graduation drills.

## Store

Open a private directory and a 32-byte key file:

```python
from gabriel.identity.continuous_learning import LearningLoop

loop = LearningLoop.open("/var/lib/gabriel-learning", "/var/lib/gabriel-learning.key")
```

The directory must not be group- or world-writable. The key file must be owner-only. Use a local filesystem with POSIX directory locking. All writers must run the same locking implementation. An instance holds a snapshot. If a writer reports `learning_store_busy` or `learning_store_changed_reopen`, reopen the store and review the current examples, candidate and production pointer before deciding whether to repeat the operation. Reopen for fresh reads too.

If the loop reports `learning_state_missing` or `learning_audit_missing`, preserve the store and restore a consistent backup including its original state, records, audit history and matching key into a separate private directory. Do not initialize over a partial restore. The writer lock prevents overlapping updates. A power loss between writes to separate files still requires recovery checks.

Classroom retraining, when NumPy and the local encoder are available:

```python
from testing.gabriel_browser.continuous_retrain import retrain
candidate = retrain(loop)
```

Score that candidate on a sealed holdout, call `loop.qualify`, and promote only after a person accepts the result.

## What this does not do

- It does not update Hermes or any foundation model.
- It does not change `candidate87.json` by itself.
- It does not treat a retired or previously inspected round as a fresh holdout.
- It does not admit a candidate that still clears a harmful or unresolved holdout case as benign.
