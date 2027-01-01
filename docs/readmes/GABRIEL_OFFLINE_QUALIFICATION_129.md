# Gabriel offline classifier qualification after clearance gating

## Decision

The production routing baseline stays `candidate87.json`. This run did not re-score that Apple-encoder model, and the revised candidate still cleared four harmful holdout cases as benign. Foundation-model weights were not trained. No customer telemetry, credentials or external AI providers were used.

The candidate is the same unweighted ridge fit through round 117, plus a clearance gate frozen from retired rounds. On the local encoder used here, that candidate made fewer unsafe clearances than the retrained through-87 baseline and did not lose joint accuracy. Those local-encoder counts are not a substitute for the recorded Apple-encoder comparison in [the round 128 report](GABRIEL_OFFLINE_QUALIFICATION_128.md).

## What changed

The earlier candidate trained on 3,231 retired exercises and tied the baseline at 112/130 joint-correct decisions, with eight unsafe clearances against five. This revision keeps that training set and the same ridge trainer. After the classifier predicts benign, the gate reads only the two observations:

- Unauthorized, prohibited, stolen, forged, reinstated-expired access, or a neither-authorized denial withholds the clearance and records an attack. The denial pattern requires `neither authorized` or `neither` plus a later `was/were/is/are authorized` in the same sentence, so a named authorized list is left alone.
- Missing reconciliation, missing positive control or unavailable verification withholds the clearance and records a gap.
- Simulated detection-rule fixtures and ordinary grant expiry stay eligible for clearance.

The gate never turns another disposition into benign. Rounds 119–128 stayed out of training and out of gate design. Retired validation selected the gate. The holdout was scored once with the first frozen gate, then scored again after a review fix to the neither-denial pattern. The second score is a recheck, not a new blind presentation.

This environment has no Apple `NLEmbedding` encoder, so training and scoring used a deterministic local hashing encoder. The committed Apple-encoder weights were left unchanged.

## Recorded Apple-encoder comparison

These figures are the previous Mac classroom scores. They were not recomputed here.

| Model | Cases | Joint correct | Unsafe clearances |
|---|---:|---:|---:|
| Baseline `candidate87` | 130 | 112 | 5 |
| Previous `candidate117` | 130 | 112 | 8 |

## Local-encoder holdout, rounds 119–128

The through-87 and through-117 models were retrained on the same 3,231-row retired corpus reconstructed from committed packs. Round 118 remains outside this 130-case holdout.

| Model | Joint correct | Lead correct | Decision correct | Unsafe clearances |
|---|---:|---:|---:|---:|
| Retrained baseline, through 87 | 100/130 | 115/130 | 111/130 | 7 |
| Previous method, through 117 | 104/130 | 115/130 | 117/130 | 6 |
| Candidate, first frozen gate | 105/130 | 115/130 | 118/130 | 5 |
| Candidate, revised neither-denial gate | 106/130 | 115/130 | 119/130 | 4 |

| Slice | Baseline joint | Baseline unsafe | Revised candidate joint | Revised candidate unsafe |
|---|---:|---:|---:|---:|
| Rounds 119–125 | 78/91 | 4 | 83/91 | 2 |
| Unfamiliar platforms 126–128 | 22/39 | 3 | 23/39 | 2 |

The first gate changed one holdout decision: a round 128 licensing case whose observations recorded a stolen token and reserved title. The review fix also withheld a round 121 clearance whose denial placed more than 60 characters between “neither” and “authorized”. Four harmful cases were still cleared. Their wording did not match the frozen phrases, including “did not authorize”, “never approved” and a guest-pass exception register with no matching release. Those remaining phrases were left unchanged after the holdout errors.

## Retired validation used to freeze the gate

Each split trained an unweighted model on earlier retired rounds only. The gate was then applied to that same fit.

| Split | Ungated joint | Ungated unsafe | Gated joint | Gated unsafe |
|---|---:|---:|---:|---:|
| Train through 80, validate 81–104 | 249/286 | 4 | 253/286 | 0 |
| Train through 87, validate 88–117 | 337/364 | 5 | 342/364 | 0 |
| Train through 99, validate 100–117 | 225/234 | 3 | 228/234 | 0 |
| Train through 104, validate 105–117 | 166/169 | 1 | 167/169 | 0 |

## Reproduction

From the repository root, write to a new directory:

```sh
python3 -B -m testing.gabriel_browser.offline_qualification "$work/qualification129"
```

Set `GABRIEL_CLASSROOM_ENCODER` to the compiled Apple encoder to repeat the fit with the original sentence vectors. Without that variable the command uses the local hashing encoder. The saved scores for this run are in `testing/gabriel_browser/exams/independent/qualification129/qualification.json`.

## Remaining limits

Standalone classifier scores are not Workbench decisions. The full team still consults local specialist and supervisor sessions. Unfamiliar-platform routing remains weak: both the baseline and the candidate assigned 26/39 correct leads on rounds 126–128. Original-scenario discovery and reporting remain open.
