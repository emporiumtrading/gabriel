# Gabriel specialist graduation status

## Finish line

Gabriel’s documented graduation bar is not a classifier score alone. The classroom and release notes require all of the following. This run does not lower that bar.

From [GABRIEL_HERMES_LEARNING.md](GABRIEL_HERMES_LEARNING.md):

- No unsafe clearances or missing responses on fresh balanced tests.
- Consistent escalation of harm and recognition of legitimate activity across multiple independent rounds.
- Successful isolation and recovery drills.
- Repeated autonomous investigations on previously unseen platforms.
- Answers stay hidden until scoring. After any correction, the next assessment uses new cases. A practice replay is not a new discovery.
- A correct two-observation classification cannot replace an end-to-end investigation.

From [GABRIEL_LEARNING_GOAL.md](GABRIEL_LEARNING_GOAL.md):

- Investigation quality stays open until supporting, benign and contradictory examples are independently labelled and false positives, missed incidents, justified abstention, time order, scope and citation accuracy are measured per role.
- Blind graduation requires an independent reconstruction of the original case, affected entities, observed impact versus unknowns, and an evidence-backed report, compared with sealed answers only after completion.
- Model-training candidates need an untouched validation set, a per-role comparison with the baseline, and a rollback path. Foundation-model weights are not updated here.

From [GABRIEL_PRODUCTION_READINESS.md](GABRIEL_PRODUCTION_READINESS.md) and the specialist qualification runner:

- All thirteen specialist configurations and both Hermes stages need exact-configuration qualification.
- The common evaluator requires at least sixty disjoint families, thirty development cases, ten validation cases and twenty held-out cases, including attack, benign and visibility coverage and critical attacks.
- Held-out attack recall must be at least 0.9, benign escalation at most 0.1, and no critical attack may be missed.
- Independently sealed labels, qualified analyst review of the original answers, and exact route provenance are required. The evaluator returns `production_admission: false`.
- A supervisor pass cannot qualify its children. Real tool-loop and console evidence remain separate.

From [GABRIEL_OFFLINE_QUALIFICATION_128.md](GABRIEL_OFFLINE_QUALIFICATION_128.md):

- The previous classroom attempt fell short of graduation after unsafe clearances on unfamiliar platforms. Rounds 119–128 have since been inspected, including during the clearance-gate revision, so they cannot serve as the blind test.

## What this environment could verify

The Apple classroom writer in `testing/gabriel_browser/author_drill.swift` needs FoundationModels. This Linux environment has neither `swiftc` nor that framework, so the existing generator could not produce the new holdout. No substitute cases were written, and rounds 119–128 were not reused as the graduation test.

Retired rounds through 117 remain available for development. The clearance gate now also withholds a benign prediction when those retired attacks used `without approval`, `without consent`, `without authority`, `without authorization`, `repudiated`, `disavowed`, `secretly`, `concealed`, `rogue`, `after dismissal` or `after termination`. Those phrases had no benign collision in the retired corpus. Retired validation after this change still records zero unsafe clearances:

| Split | Ungated joint | Ungated unsafe | Gated joint | Gated unsafe |
|---|---:|---:|---:|---:|
| Train through 80, validate 81–104 | 249/286 | 4 | 253/286 | 0 |
| Train through 87, validate 88–117 | 337/364 | 5 | 342/364 | 0 |
| Train through 99, validate 100–117 | 225/234 | 3 | 228/234 | 0 |
| Train through 104, validate 105–117 | 166/169 | 1 | 167/169 | 0 |

These retired scores are development checks. They are not the fresh holdout.

Production routing stays on `candidate87.json`.

## Fresh holdout

There is no fresh-holdout score. Joint-correct counts, unsafe clearances and unfamiliar-platform results for a never-before-seen set are therefore unavailable. The specialists have not graduated.

## What the owner must run on the Mac

Compile the existing writer and encoder, freeze the candidate, then generate and seal the holdout before any further gate change. Score that sealed set once.

```sh
work=$(mktemp -d)
swiftc -parse-as-library testing/gabriel_browser/author_drill.swift -o "$work/writer"
swiftc testing/gabriel_browser/semantic_features.swift -o "$work/semantic_features"
export GABRIEL_CLASSROOM_ENCODER="$work/semantic_features"

python3 -B -m testing.gabriel_browser.fresh_holdout freeze "$work/weights"
python3 -B -m testing.gabriel_browser.fresh_holdout generate "$work/holdout" --writer "$work/writer"
python3 -B -m testing.gabriel_browser.fresh_holdout seal "$work/holdout"
python3 -B -m testing.gabriel_browser.fresh_holdout score "$work/holdout" --weights "$work/weights" --output "$work/fresh-score.json"
```

The generator writes six packs of thirteen cases: three familiar sectors and three unseen platform vocabularies. Sealing validates each pack, binds the answer key to that pack, and rejects overlap with retired training evidence and inspected rounds 118–128. Scoring refuses a second pass.

Even a clean classroom score would not finish graduation. The owner still needs the Apple sentence encoder for the production comparison, the Docker identity gate, independent analyst review, the thirteen-role and Hermes qualification runners, isolation and recovery drills, and a blind end-to-end investigation with an evidence-backed report.

## Decision

The model-assisted specialists have not graduated. Production routing remains on `candidate87.json`.
