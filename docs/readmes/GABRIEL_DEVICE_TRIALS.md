# On-device specialist trials

**Status — supervised development.** No external providers, live cases, installed services or browser profiles were used. No language model weights were updated. All incident labels are development judgments by the exercise author. The author also worked on the system. Fresh means not previously given to that revision. Independent qualification is outstanding.

## Live Workbench path in the local build

When enabled, each new approved browser capture starts a new advice cycle. The 13 local workers first run their evidence-eligible checks. Each worker with a supported check can request its own on-device follow-up. A private queue sends the role, up to four completed check names, a review priority, an authorization or coverage category and a peer disagreement flag. No raw page, URL, identifier, log line, timestamp, credential or evidence reference goes to the Mac model. Evidence links stay in the Workbench.

The Mac process uses one fresh model session per request, handling the queue serially. It selects one of four predefined questions per role. The extension displays the suggestion alongside the relevant evidence. Advice cannot alter findings, issue browser commands, close cases or authorize actions. New evidence supersedes pending requests. Stop discards pending work and ignores late answers. An already running inference can finish locally. Advice expires if the Workbench reads a pending request after 120 seconds. It is session-only. Case history reconstructs the evidence priorities, not the Mac model responses.

The first model run returned the same generic request for all roles. The revised menu has 52 domain-specific choices. An isolated test under user 10001 received all 13 results on a five-view fixture. Identity Access chose session timing versus privilege changes. Evidence Review requested the original receipt. The model sees only the bounded context, so a sensible question does not establish that its answer is true. The isolated exercise tested the room-to-model round trip and the browser smoke checked navigation separately. A separate Chromium test rendered the actual extension panel against a simulated feed at 390 pixels wide. It refreshed without a new capture, showed both correct evidence links and stayed within the viewport. Combined live acceptance is outstanding.

## Offline checks

The final selected suite passed 1,587 checks (1,519 existing worker, database and Workbench tests, five device tests and 63 classroom tests). Three variants of a generated console exercise followed observed links across four modules, excluded a destructive link, distinguished reported approval from unknown and denied authority, and rendered evidence citations. The generated browser smoke passed navigation, Stop, encrypted replay and continuation. These controls do not prove general navigation or a complete investigation on unfamiliar products.

## First attempts

The incident classifier ran separately from the structured Workbench advice. Each case had two observations. The on-device reader proposed a lead, a local domain matcher selected the team and separate sessions reviewed the records. A strict decision requires escalation for documented attacks, a benign outcome for authorized cases and abstention for coverage gaps. Urgent unresolved review counts as a miss on that measure. Joint scores require the correct lead and strict decision. Each batch below tested one case per intended specialty. Different revisions were used across batches.

| Set | Lead | Strict | Joint | Attacks escalated / urgent / abstained | Benign correct | Gaps correct |
| --- | --- | --- | --- | --- | --- | --- |
| Fieldwork | 13/13 | 10/13 | 10/13 | 2 / 2 / 1 | 5/5 | 3/3 |
| Rotation | 13/13 | 11/13 | 11/13 | 2 / 2 / 0 | 5/5 | 4/4 |
| Partial records | 13/13 | 9/13 | 9/13 | 3 / 4 / 0 | — | 6/6 |
| Approval scope | 12/13 | 10/13 | 9/13 | 3 / 3 / 0 | 7/7 | — |
| Separate-file exam | 10/13 | 11/13 | 9/13 | 3 / 2 / 0 | 4/4 | 4/4 |

Across the five revisions the team chose 61/65 intended leads and reached 51/65 strict decisions. Both were correct together on 48/65 cases. Of 27 attacks, 13 were escalated, 13 remained urgent and unresolved and one received an abstention. No attack was cleared. All 21 benign cases and all 17 pure visibility gaps matched their labels. This is a descriptive history across different versions. No single version has earned that combined score.

The first four sets are recorded in [first attempts](../../testing/gabriel_browser/exams/first_attempts.csv). The separate-file exercise has an archived [pack](../../testing/gabriel_browser/exams/first_rotation/pack.json), [key](../../testing/gabriel_browser/exams/first_rotation/key.json) and [first receipt](../../testing/gabriel_browser/exams/first_rotation/receipt.json). Its recorded digest was `ca629a9e6feddb0ee138007dbcf7e94a5cddfe02c8b20b7c3ced6fcdc40f0a58`. These public development cases must never be reused for independent qualification.

Fieldwork missed the significance of a disclosure without consent. After instruction changes, the same set scored 12/13 on replay. The first score stands. In the scope test, Alert Triage led a background collection case while Threat Hunting served as challenger. The role-specific model exercises do not assess the accuracy of evidence citations or attack-chain reconstruction.

The previous 20-case regression scored 19/20 against its draft rubric. All eight attacks were escalated, all six routine cases were cleared and five of six visibility gaps got abstentions. One gap was escalated. This set informed adjustments to distinguish an approved scope with no additional activity from a denial of permission. It cannot count toward qualification.

On the separate-file exam, normalizing vocabulary for containment, correlation and restoration increased intended lead matches from 10 to 12 on replay. Removing the ambiguous word “point” from the matching vocabulary raised the next replay to 13/13. The additional generic “system” filter did not change routing for any of the 169 case and proposed-lead combinations. Decisions remained 11/13. The identity and response cases still received urgent review instead of escalation. The [final replay](../../testing/gabriel_browser/exams/first_rotation/verified.json) digest is `65d37d55dd7038a65785519820abb4d0e8e80c040c006cd5127abbffb9b4144d`.

## Remaining qualification work

1. Obtain an independently authored and scored holdout containing unfamiliar tools, multi-step activity and realistic benign variations. Keep the original blind scenario outside training. The classroom currently accepts two records per case.
2. Check whether each suggested follow-up recovered the missing evidence. A menu selection cannot establish investigation quality. Test conflicting approvals, incomplete visibility and false referrals across every specialty.
3. Verify new live advice visually in an isolated Workbench with an approved local extension. Test the full loop from tab discovery to evidence selection, entity and timeline reconstruction, independent review, cited report and revocation. The classroom classifier has no authority in that path.
4. Keep this version out of unsupervised use. Incomplete results, independent grading, report accuracy and transfer to unrelated consoles remain open. Do not treat additional replays as new qualification evidence.

## Local reproduction

Only use a dedicated private directory and the locally compiled reviewer. The optional overlay requires a rebuilt Workbench and the matching extension. Use an isolated installation for development. The overlay is off by default.

```sh
export GABRIEL_DEVICE_QUEUE="$(mktemp -d)"
work=$(mktemp -d)
swiftc -parse-as-library tooling/scripts/gabriel_local_reviewer.swift -o "$work/reviewer"
python3 -B tooling/scripts/gabriel_device_review.py "$GABRIEL_DEVICE_QUEUE" "$work/reviewer"
```

Include `compose.gabriel-device-review.yml` as an overlay in that test installation. The model must already be available on-device. The host helper checks directory owner and permissions. Use a fresh directory per test installation. On crash, do not reuse a queue containing stale requests. The classroom scripts accept the compiled reviewer path as their single argument.

## Blind scoring

Run the two commands in separate stages. Keep the answer key with a different evaluator until the first stage has finished. Record the receipt digest separately and compare it before grading. The digest detects changes if the original digest was preserved independently. It does not authenticate the author or seal the dataset.

```sh
python3 -B testing/gabriel_browser/blind_exam.py run "$work/reviewer" pack.json receipt.json
python3 -B testing/gabriel_browser/blind_exam.py grade receipt.json key.json
```

The synthetic pack contains only observation pairs and missing evidence. The key includes the digest of the normalized pack and the expected lead and class in matching order. The runner refuses extra fields and duplicate observation pairs. It writes a new receipt without overwriting an existing one. The grading command needs no model.
