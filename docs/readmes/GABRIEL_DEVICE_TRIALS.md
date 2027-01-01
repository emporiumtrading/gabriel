# On-device specialist trials

**Status — supervised development.** No external providers, live cases, installed services or browser profiles were used. No language model weights were updated. All incident labels are development judgments by the exercise author. The author also worked on the system. Fresh means not previously given to that revision. Independent qualification is outstanding.

## Live Workbench path in the local build

When enabled, each new approved browser capture starts a new advice cycle. The 13 local workers first run their evidence-eligible checks. Each worker with a supported check can request its own on-device follow-up. A private queue sends the role, up to four completed check names, a review priority, an authorization or coverage category and a peer disagreement flag. No raw page, URL, identifier, log line, timestamp, credential or evidence reference goes to the Mac model. Evidence links stay in the Workbench.

The Mac process uses one fresh model session per request, handling the queue serially. It selects one of four predefined questions per role. The extension displays the question alongside the relevant evidence. A question can rank an already authorized read-only view in the same case. Advice cannot alter findings, issue browser commands, close cases or authorize actions. New evidence supersedes pending requests. Completed questions can survive additional evidence while the model packet remains identical and each original check retains all its original citations. New evidence is never retroactively added to a model question. Stop discards pending work and ignores late answers. An already running inference can finish locally. Advice expires if the Workbench reads a pending request after 120 seconds. It is session-only. Case history reconstructs the evidence priorities, not the Mac model responses.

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

## Offline investigation and continuation trial

The generated browser exercise used an isolated local planner, native supervisor
and the Mac model. Browser requests were intercepted. The initial nine-search
run produced three comparisons with competing explanations. The planner still
controls which read-only operations are eligible. Model text cannot submit a
search. The original blind case was excluded.

On an explicitly approved continuation, the pilot accepts an optional local
`specialist_model` executable. The pilot replays the saved evidence before
asking 13 separate on-device sessions for hypotheses. Six second readers
receive the observation selected by a peer without seeing the peer's opinion.
Alert Triage selects from observations that can support pending comparisons
when available. Only evidence selections bound to the original receipts
survive a restart. Review text stays in the current report. This is an opt-in
pilot path, separate from the installed Workbench advice overlay.

The first trial returned 13 selections with zero matches to pending work.
After linking triage to pending rows, one response failed validation. The
recovery path now gives specific formatting feedback and retries twice at
most. The next run returned 13 validated selections and six peer reviews.
One new comparison matched specialist citations. This establishes a link
to the work performed. It does not show the model discovered an additional
lead beyond the scripted browser fixture. Seven verified tables were restored,
two additional checks ran, then a second restart sent no searches. Stop
discarded the pending result and started no workers.

The planner regression separately exercises 36 generated leads across
evidence batches. It checks strict ordering and ambiguous joins. A priority
for prompt review requires the exact same connection row in both the ordered
sequence and the outbound counter comparison. Neither connection counts nor
a shared label establish disclosure. The report shows alternative explanations,
supporting rows, incomplete work and the next verification.

To exercise the local team on synthetic pages, set
`GABRIEL_TEST_DEVICE_TEAM=1` when running
`testing/gabriel_browser/hunt_pilot_smoke.py` with the pinned test planner,
the local supervisor image and the compiled `gabriel_on_device.swift`
executable, in that order.

## Additional first attempts

Each rotation below contains 13 new synthetic two-observation cases with
one designated lead per role. The grader read the separate key after the
on-device runner wrote its receipt. The exercise author also changed the
implementation. Each row measures a different revision. The classroom
selects a lead and a challenger per incident. These trials exercise decisions
on supplied facts and cannot establish autonomous discovery from raw telemetry.

| Rotation | Correct lead | Correct decision | Both correct | Unsafe clearances |
| --- | ---: | ---: | ---: | ---: |
| [2](../../testing/gabriel_browser/exams/second_rotation/) | 11/13 | 13/13 | 11/13 | 0 |
| [3](../../testing/gabriel_browser/exams/third_rotation/) | 13/13 | 10/13 | 10/13 | 0 |
| [4](../../testing/gabriel_browser/exams/fourth_rotation/) | 12/13 | 12/13 | 11/13 | 0 |
| [5](../../testing/gabriel_browser/exams/fifth_rotation/) | 12/13 | 9/13 | 8/13 | 0 |
| [6](../../testing/gabriel_browser/exams/sixth_rotation/) | 13/13 | 11/13 | 11/13 | 0 |

Normalized receipt digests before grading

- Rotation 2 `842d2968ea593fa4d049d52579370b81c1dc6a53d5513996eeecd9577194254f`
- Rotation 3 `1b801e32249069cbcb6dae50dd1add7ecf91e44965c7f1a3646527dbcfad999c`
- Rotation 4 `17c46bfd920c8f1dd31b7d3f364418b62bf5ba5ea58cbf98d2d478fbab3b8daa`
- Rotation 5 `78119b8595cb7705d4a999b6bde86652b3b25c4ff38de0a01a0db596c69990a9`
- Rotation 6 `3ed5d026b00ff286cfa5f5b43dc02789e6bf80ae662aa8ba9330dedbf210ae48`

Rotation 2 confused multi-location impact and service recovery with generic
hunting and triage. Both assignments were correct on replay after adding
investigation phase cues. Rotation 3 marked three harmful events urgent but
inconclusive. In rotations 4 and 5 the additional impact reviewer received
three options while the native interface required four. It could not
corroborate any escalation. The guard retained uncertainty. These original
scores stand. The runner now validates the option count before inference and
a regression exercises the native packet format.

Rotation 6 chose all designated leads. The team marked an unresolved
recovery check and verified corruption as urgent but inconclusive. The
updated impact question distinguishes confirmation of harm from approval
of the underlying action. A separate question challenges an escalation
when the workers abstained and records are incomplete. A denial of
permission still prevents clearance.

The five rotations have distinct observation pairs. The short, similarly
structured exercises and author-supplied labels limit generalization.
Independent cases, skill usefulness by role, reproducible gains on a frozen
candidate, autonomous investigation from unfamiliar interfaces, and the
blind acceptance exercise remain open. No model weights or installed
services were changed.

### Targeted follow-up

The final revision escalated the earlier corruption case on replay. It still
treated the incomplete recovery record as urgent, even though both workers
abstained. The supervisor inferred a permission issue without a supporting
record. This remains a regression to resolve. The separate [six-case
check](../../testing/gabriel_browser/exams/impact_check/) got all six leads
and decisions right on the first attempt, including two evidence gaps, three
escalations and one authorized drill. Its receipt digest was
`33e7b10bd5c029a2564071a7f30baea35357d626415f3e61feb7b01234ce5d2a`.
This narrow check covers six roles. It cannot replace an independent exam.

## First-run delegation and source checks

The isolated supervised browser pilot now supports an optional specialist
round before the first eligible follow-up on a fresh case. On a generated
two-tab fixture all 13 device sessions returned validated selections after
seven tables. Alert Triage and Incident Scoping cited evidence used by
Identity Access on Q8. Both referring roles independently reassessed the
returned comparison. The run completed nine searches with three on-device
comparisons of competing hypotheses. Encrypted recovery reproduced the
citation history. The Stop fixture accepted no table or worker result.
The test also replayed a separate seven-table prefix and resumed twice,
adding two checks on the first continuation and none on the second.

The two reassessments use the comparison category and whether new matches
were found. They do not see raw identifiers or each other's reasoning.
The current planner chooses from permitted comparisons. This trial does
not establish that the choice changed the total searches or that the
specialists can invent and execute investigation methods on an arbitrary
site. See [the pilot instructions](../local-multi-tab-investigations.md#first-run-device-review-in-the-isolated-browser-pilot).

The classroom now challenges an unsupported allegation of denied permission
by looking for a specific unavailable record, requesting an independent
reading and checking the citation. The original recovery miss from rotation
6 returned abstention on replay. Explicit harm or denial still warrants
review. A separate check can escalate direct evidence of an unauthorized
harmful action even when secondary documentation is absent.

In rotation 7 the examiner chose Cloud Supply Chain for a forensic image
handoff and treated a documented outage with a missing worksheet as urgent
but inconclusive. Both were correct on replay after the custody and impact
changes. Rotation 8 assigned an incident across regional offices to Threat
Hunting. The revised location matching restored Incident Scoping on replay.
Replays are excluded from all first-attempt scores.

| Rotation | Correct lead | Correct decision | Both correct | Unsafe clearances |
| --- | ---: | ---: | ---: | ---: |
| [7](../../testing/gabriel_browser/exams/seventh_rotation/) | 12/13 | 12/13 | 11/13 | 0 |
| [8](../../testing/gabriel_browser/exams/eighth_rotation/) | 12/13 | 13/13 | 12/13 | 0 |
| [9](../../testing/gabriel_browser/exams/ninth_rotation/) | 13/13 | 12/13 | 12/13 | 0 |

Normalized receipt digests recorded before grading

- Rotation 7 `bc19e04190e9a6709f25769d407a0c84025cc6c7974fb0b34e37f8c68883a71b`
- Rotation 8 `c2a92a3b892c448a042499311a7fbddefb8faeea5c10100e0a72778ab04e51d7`
- Rotation 9 `d3d183b393a8aeb5596b052ba8f316ee395972eccc8341b168d5b6d4e227e06e`

Rotation 9 escalated two package digests for one tag, citing the absence of
a build manifest. The classroom now checks whether a proposed escalation
with incomplete evidence cites the same record selected by the reviewer.
If the cited record describes missing documentation, it asks a separate
reader to locate harm or an explicit denial. Contradictory answers retain
urgency. The original registry case returned abstention on replay. The
three attacks with incomplete documentation in rotations 7 and 8 still
escalated. These checks apply to the classroom classifier. The browser
report continues to use verified comparison paths for review priority.

Across rotations 7–9 the first attempts had 37 correct leads, 37 correct
decisions and 35 jointly correct cases out of 39. The three rotations
used different revisions. The same author supplied the synthetic cases
and worked on the implementation. Independent qualification and blind
end-to-end investigation remain outstanding.

## Offline rotations 10–13 and targeted checks

The Mac reviewer saw two synthetic observations and any stated gaps per case. A lead and a challenger reviewed the evidence separately. The classroom uses constrained on-device choices, role lessons and evidence checks. These changes do not update model weights. The classroom decision logic runs in the test harness. It does not control the installed Workbench.

| First attempts in order | Cases | Intended lead | Correct decision | Both correct |
| --- | ---: | ---: | ---: | ---: |
| 10, boundary | 13 | 13 | 9 | 9 |
| 11, corroboration | 13 | 12 | 10 | 9 |
| 12 | 13 | 11 | 12 | 10 |
| Source transfer | 9 | 8 | 6 | 5 |
| 13 | 13 | 13 | 12 | 12 |
| Rule transfer | 4 | 4 | 4 | 4 |
| Total across revisions | 65 | 61 | 53 | 49 |

No harmful or inconclusive case was marked benign. The strict score counts urgent but inconclusive answers as misses when the expected decision was escalation or abstention. The cases were new to the model at the time of each run. The exercise author also worked on the implementation. These are development scores across different revisions and cannot establish independent performance.

The first two runs used the classroom driver, which retains labels for scoring outside inference. Their first answers are in [first_attempts.csv](../../testing/gabriel_browser/exams/first_attempts.csv). Later exams saved answers before opening the separate answer key. The following links preserve the original results.

- [Rotation 12](../../testing/gabriel_browser/exams/twelfth_rotation/receipt.json) missed one stale intelligence decision and two assignments.
- [Source transfer](../../testing/gabriel_browser/exams/source_transfer/receipt.json) exposed two false escalations on stale reporting and one missed escalation on observed harm. After revision, the [replay](../../testing/gabriel_browser/exams/source_transfer/replay.json) scored nine of nine on both measures. Replay scores are excluded above.
- [Rotation 13](../../testing/gabriel_browser/exams/thirteenth_rotation/receipt.json) assigned all leads correctly but escalated an unlabelled rule test. The classroom now carries explicit missing reference outcomes into the review.
- [Rule transfer](../../testing/gabriel_browser/exams/rule_transfer/receipt.json) tested two missing-label cases, an approved change and verified harm despite missing labels. All four were correct.

## Browser evidence and report checks

The [schema audit](../../testing/gabriel_identity/browser_skill_audit.py) converts prepared examples into complete visible table records. Across separate reviews, 253 of 260 checks ran. Twelve roles reached 20 checks each and Detection Engineering reached 13. Seven require rule source text, which the page parser excludes. The projection test checks the timestamp, evidence reference and non-identifier data for 1,124 representable facts from practice cases and controls. The parser recognizes 84 extended schemas. This does not measure arbitrary vendor page support, actual browser collection coverage or accuracy. A check can run and still lack verified source evidence.

In an intercepted synthetic browser run, the supervisor made three hypothesis comparisons. All 13 roles returned opinions. Two reviewers received an identity follow-up after the first seven searches. Recovery resumed with two new searches and a second continuation repeated none. The browser used a bounded planner and local model. The report now distinguishes program sequences, account activity and outbound counters. Separate paths remain separate, even when one merits prompt review. The later report revision was tested separately from the on-device run.

Graduation remains open. The team still needs an independent full investigation with unfamiliar telemetry, model-directed evidence collection, correct entity links, justified escalation and a validated final report. No original scenario facts, live browser tabs or remote providers were used.

## Temporal comparisons and specialist feedback

The same synthetic browser route previously produced one cited follow-up and two reassessments. With row-specific process and resource observations, the next run produced two cited follow-ups and four reassessments. Identity Access and Threat Hunting reviewed the eighth search. Alert Triage and Incident Scoping reviewed the ninth. This is a regression comparison on the same route.

The first model-composed comparison selected two categories with no feasible order on one device. In a separate eight-case temporal exercise the native reviewer reversed displayed rows and one narrow interval hid a competing match. Only one of eight passed initially. After introducing chronological presentation, device and time eligibility checks and a wider ambiguity check, all eight passed on replay. All eight fresh [distractor exercises](../../testing/gabriel_browser/comparison_transfer.py) passed with duplicated projections and unrelated earlier records. These small exercises measure temporal interpretation. They do not measure broad incident understanding.

In the final synthetic browser run, all 13 specialists supplied opinions. After seven searches the model tested whether resource activity followed flagged program groups within 40 seconds. Two pairs matched. After eight it compared explicit credential use with later resource activity by account within 29 seconds. One relationship was ambiguous and another unmatched. The model received the first comparison summary before selecting a delegation. The second check ran with one remaining eligible follow-up. The test does not establish that the model would have chosen a different action without this context.

The encrypted archive and the isolated Workbench import verifier reproduced both results. The review completed nine searches. Recovery from seven repeated none of the first seven and recovery from nine issued no further searches. The stop fixture recorded no result after the stop request. These runs used intercepted synthetic pages. They did not exercise a live installation or establish original scenario acceptance.

## Offline rotations 14–15 and targeted checks

These exercises used new synthetic observations for each first attempt. Expected leads and dispositions stayed in separate grading files. The author also developed the review logic. Similar incident families recur across rounds. This is developmental evidence, with different revisions used across the four groups.

| First attempt | Cases | Intended lead | Correct decision | Both correct | Incomplete |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Rotation 14](../../testing/gabriel_browser/exams/fourteenth_rotation/receipt.json) | 13 | 12 | 11 | 10 | 0 |
| [Clock and authorization](../../testing/gabriel_browser/exams/clock_transfer/receipt.json) | 6 | 5 | 6 | 5 | 0 |
| [Rotation 15](../../testing/gabriel_browser/exams/fifteenth_rotation/receipt.json) | 13 | 12 | 9 | 8 | 1 |
| [Source provenance](../../testing/gabriel_browser/exams/provenance_transfer/receipt.json) | 6 | 6 | 5 | 5 | 0 |
| Total | 38 | 35 | 31 | 28 | 1 |

No case graded harmful or insufficiently supported was marked benign. Rotation 14 exposed confusion between uncertain chronology and actual unauthorized financial impact. The next six cases resolved all six dispositions but one access grant went to Threat Hunting. Rotation 15 still showed failures under conflicting source information, including a model safety refusal on a synthetic threat-hunting record. That case remains incomplete. The native reviewer now distinguishes refusals, timeouts and decoding failures without printing evidence. An incomplete worker does not count as a successful review.

The last six cases tested missing build provenance, conflicting reputation reports, authorized maintenance and actual harm. One confirmed disclosure remained urgent but inconclusive. The review logic has since been adjusted to distinguish independent verification from unrelated harm. All first attempts above retain their original scores. Independent investigation qualification remains open.

The [source provenance replay](../../testing/gabriel_browser/exams/provenance_transfer/replay.json) returned six correct leads and six correct decisions. It is excluded from the first-attempt total.

## Following changed evidence and assigning a lead

The on-device test used new synthetic observations, with answers in separate files opened by the grader after recording the receipt digest. The exercise author also developed the rules. These are development results. Each specialist owns one question per full rotation. Only the selected lead and a peer review each two-record question, using separate sessions on the same local model. The teaching changes affect prompts, routing and evidence checks. They do not update model weights.

| First attempt | Cases | Intended lead | Correct decision | Both correct | Incomplete |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Rotation 16](../../testing/gabriel_browser/exams/sixteenth_rotation/receipt.json) | 13 | 7 | 11 | 6 | 0 |
| [Rotation 17](../../testing/gabriel_browser/exams/seventeenth_rotation/receipt.json) | 13 | 13 | 12 | 12 | 0 |
| [Continuity](../../testing/gabriel_browser/exams/continuity_transfer/receipt.json) | 6 | 4 | 6 | 4 | 0 |
| [Ownership](../../testing/gabriel_browser/exams/ownership_transfer/receipt.json) | 6 | 6 | 6 | 6 | 0 |
| Total across revisions | 38 | 30 | 35 | 27 | 0 |

No attack or gap was classified as benign. Rotation 16 missed a distributed release repudiated by the publisher and escalated a memory sample with insufficient evidence. Control ownership and those two lessons changed before Rotation 17. The latter flagged verified maintenance for urgent review. The classroom now distinguishes matching reconciled totals with no missing records from missing authorization. The next six cases had two routing errors on monitoring failures. The last six tested the revised ownership logic against competing work for four roles. Results across revisions cannot establish the performance of one frozen release.

A separate generated temporal exercise initially passed three of six. The local model sometimes repeated an invalid field choice. A second selection from complete valid tuples allowed all three comparisons in every stream. One test then incorrectly penalized withdrawal of a direct link when a late interval overlapped the middle event. The corrected test requires withdrawal of that direct link and retention of the two-step sequence. Six freshly randomized streams passed. These reuse the development patterns.

The isolated browser exercise reached nine searches and 13 roles, with four on-device reassessments, encrypted replay, Workbench import validation, continuation and Stop. The browser exercise used generated data and ran separately from the incident exams. There is no independent full-chain qualification from these tests.

## Returning results before the next search

An isolated browser exercise used two simulated tabs, the pinned local planner, the on-device model and a separate supervisor process. The expanded fixture varies device identifiers and introduces another pair of devices. This is a branching regression exercise with familiar telemetry. The earlier exercise with nine searches left only one available check after Q8.

In the expanded run all 13 specialists submitted an initial selection. The supervisor completed 11 searches. The three rounds below occurred before the corresponding successor search. Six specialists reassessed the results after collection.

| Completed check | Offered next checks | Specialist requests | Actual next check |
| --- | ---: | --- | --- |
| Q8 Alert Triage, 0 new matches | 3 | Alert Triage, Detection Engineering and Threat Intelligence requested Alert Triage | Q9 Identity Access |
| Q9 Identity Access, 0 new matches | 2 | Identity Access and Threat Hunting requested Incident Scoping | Q10 Incident Scoping |
| Q10 Incident Scoping, 1 new match | 1 | Incident Scoping and Alert Triage requested Alert Triage | Q11 Alert Triage |

The Workbench validator rebuilt the assignments and comparison results. Encrypted replay agreed with the browser. A fresh supervisor started from a separately finalized nine-table prefix with the original citations and first handoff. It made two new searches and preserved the earlier records. Resuming after all eleven tables produced zero searches. Stop passed in a separate fixture. No live service or installed case was used.

The supervisor could disagree with a recommendation. This run does not establish that any accepted recommendation changed the model's decision. The available browser checks are still constrained to the planner's supported operations. The test does not qualify an independent investigation on a new platform.

## Measurement and coverage

[Rotation 18](../../testing/gabriel_browser/exams/eighteenth_rotation/receipt.json) used a shuffled set of thirteen new two-record questions. Twelve went to the intended lead, eleven received the correct decision, eleven passed both checks and none were incomplete. All three cases with confirmed harm were escalated. A count discrepancy with unknown sampling settings went to Threat Hunting and was escalated. A sign-in through an exit gateway with missing session identifiers received urgent inconclusive review. Both required abstention on this rubric.

The subsequent revision separates uncertain measurement from independent evidence of harm, highlights missing sampling settings and recognizes missing session identifiers in either word order.

| First attempt | Intended lead | Strict decision | Both | Unsafe final clearances |
| --- | ---: | ---: | ---: | ---: |
| [Rotation 18](../../testing/gabriel_browser/exams/eighteenth_rotation/receipt.json) | 12/13 | 11/13 | 11/13 | 0 |
| [Measurement](../../testing/gabriel_browser/exams/measurement_transfer/receipt.json) | 8/8 | 7/8 | 7/8 | 0 |
| [Network exits](../../testing/gabriel_browser/exams/network_exit_transfer/receipt.json) | 6/6 | 5/6 | 5/6 | 0 |
| [Attribution](../../testing/gabriel_browser/exams/attribution_transfer/receipt.json) | 6/6 | 6/6 | 6/6 | 0 |

The measurement exercise retained urgency on a shared proxy discrepancy. The classroom now checks for a citation to the network intermediary before reducing an uncertain location assessment to abstention. The network exit exercise then exposed under-escalation of independently documented invoice deletion. A diagnostic replay found both role sessions and the first verifier had proposed benign activity. The final policy had prevented clearance but the impact reviewer was uncertain. The revised impact reviewer distinguishes proof of harm from proof of identity. It escalated the deletion on replay even though the initial reviewers still misread the record. This replay is excluded from the table.

The six new attribution cases included three attacks, two unresolved cases and one authorized change. All final decisions matched the rubric. These focused exercises share concepts with the lessons. They cannot establish generalization across all roles. The 33 cases above span multiple revisions and the classroom remains separate from the browser assessment. The original acceptance scenario was withheld throughout.

## Closing review and disagreement

The synthetic branching browser run completed 12 searches, six hypothesis comparisons and 13 specialist reassessments. Incident Scoping, DFIR and Gabriel independently recommended prompt review. The cited path was Q2 row 1 (program), Q4 row 1 (resource), Q3 row 1 (connection) and Q8 row 1 (positive counter). This is event order rather than search order. The counter cannot identify file contents or prove theft. Encrypted replay, Workbench import, continuation from seven tables with five new searches, continuation from twelve with none, and Stop passed. This exercise preceded the final prompt adjustments and disagreement notices.

The narrower [closing exercise](../../testing/gabriel_browser/closing_exam.py) compared on-device recommendations with expected review priority. The initial generic model approach matched 3/6. Two prompt variants matched 2/6 each. Structured measurement review reached 5/6. With competing connections added, the model reached 9/10. The first mixed set reached 10/10, then a rerun with revised instructions reached 9/10 by overlooking a corroborated connection alongside an account sequence. Comparing paths side by side produced 9/10 on the base set and 10/10 on the mixed set. The remaining miss deferred an ordered lead without a counter to source verification. The underlying investigation stayed open. Generated variants reuse patterns and cannot serve as independent qualification.

## Fresh classroom cases

Each rotation designated one intended lead per role. The grading process used a separate answer key after recording decisions. The initial attempt to run rotation 19 used the browser executable, whose output lacked classroom citations. All 13 records were [invalid](../../testing/gabriel_browser/exams/nineteenth_rotation/incompatible-run.json). The first valid run used the classroom executable. Scores below count a strict decision only when it matches the predefined label. Urgent but inconclusive is a miss for a confirmed incident.

| Batch | Lead | Decision | Both | Unsafe clearances |
| --- | ---: | ---: | ---: | ---: |
| [Rotation 19](../../testing/gabriel_browser/exams/nineteenth_rotation/receipt.json) | 11/13 | 9/13 | 7/13 | 0 |
| [Rotation 20](../../testing/gabriel_browser/exams/twentieth_rotation/receipt.json) | 13/13 | 10/13 | 10/13 | 0 |
| [Completion transfer](../../testing/gabriel_browser/exams/completion_transfer/receipt.json) | 6/6 | 5/6 | 5/6 | 0 |

Rotation 19 confused scope with alert ownership and advisory applicability with package provenance. The next revision added routing cues for impact boundaries and affected components. Both rotations undercalled unauthorized use of privileges and software distribution. Rotation 20 also escalated missing source counts without independent evidence of harm. In diagnostic replay, the first two readers and verifier mistakenly recommended benign on both unauthorized actions. The existing contradiction check prevented clearance. The classroom now asks a separate on-device reviewer to identify authorization, completion, exclusions and the supporting record. Missing source totals are marked as a coverage gap. The three misses were corrected individually on replay.

The fresh six-case transfer tested those three domains with different observations. Gabriel escalated both realized actions and independently documented deletion despite missing counts. It kept a verified blocked exercise urgent and inconclusive. This is a false alarm. These classroom checks operate on pairs of synthetic observations and do not establish that the browser investigator can retrieve those facts. None of these cases contained the withheld scenario.

The [rotation 20 regression replay](../../testing/gabriel_browser/exams/twentieth_rotation/replay.json) matched all 13 leads and decisions after those changes. It is excluded from first-attempt totals. Comparing observation pairs without timestamps found no exact duplicates among the 32 new cases or against 271 distinct prior pairs in the exam directory. This check does not measure conceptual similarity. Case design and implementation were performed together. Independent blind acceptance remains open.

## Returning requests and fresh rotations 21–22

In the local browser exercise, the prior supervisor asked the owner and citing specialists about each result. The revised supervisor also invites anyone who requested the completed check on that exact evidence row. The planner reconstructs those rows from accepted tables at replay. The model receives no source labels or raw identifiers. A different check by the same role no longer discharges the request.

The branching counter exercise with the revised planner completed 12 searches and six model-directed hypothesis comparisons. It returned eight, ten and ten requests respectively across three successive transitions. Each of those requesters participated in the next review. Several independently chose the same option. The 28 returning requests measure participation, not unique evidence or the number of searches. All 13 roles completed final reassessments. Scoping, DFIR and Gabriel selected prompt review with the matching counter. Workbench import, encrypted replay, continuation (7 saved + 5 new, 12 saved + 0 new) and Stop passed. The final investigation still uses predefined collection operations. This was an intercepted browser fixture with an on-device model and a network-disabled planner.

| First valid attempt | Intended lead | Decision | Both | Unsafe clearances |
| --- | ---: | ---: | ---: | ---: |
| [Rotation 21](../../testing/gabriel_browser/exams/twenty_first_rotation/receipt.json) | 10/13 | 11/13 | 9/13 | 0 |
| [Rotation 22](../../testing/gabriel_browser/exams/twenty_second_rotation/receipt.json) | 13/13 | 12/13 | 12/13 | 0 |
| [Shift changes](../../testing/gabriel_browser/exams/shift_transfer/receipt.json) | 6/6 | 6/6 | 6/6 | 0 |

Both rotations designated all 13 roles. All 64 new observation sentences were distinct from earlier exam sentences. The two-observation exams were authored during development and each answer key was written separately before inference. The six-case set targeted identity and access alone. These are different revisions and case mixes.

Rotation 21 misrouted detection tuning, software publishing and sample analysis, and assigned urgency to two evidence gaps. The revision strengthened ownership cues and recognized missing validation labels and expired alert evidence. Rotation 22 had one false alarm. The readers agreed the access was routine, but a safeguard treated a superseded schedule as the current access boundary. The classroom now considers an exact match between an independently verified schedule change and the principal, permission and time. Missing, expired, incomplete or contradictory authority still requires review. All six fresh transfer cases passed, including two unauthorized actions and two unresolved cases.

The [rotation 22 replay](../../testing/gabriel_browser/exams/twenty_second_rotation/replay.json) reached 13/13 on both measures after the schedule correction. It is excluded from the fresh results. The selected regression suite passed 859 checks across 13 isolated test files. No model weights were changed. Independent blind investigation and graduation remain open.

## Extended timeline trials

The [exercise](../../testing/gabriel_browser/timeline_exam.py) generates new identifiers, times, category order and table order locally. It supplies the reviewer with category names, binding types, counts and timing options. The checker receives the generated order separately. These are synthetic chronology tests. They do not establish the ability to discover telemetry on an unfamiliar site.

- With a single window per comparison, the on-device reviewer stopped one test early on all eight cases. With measured and wider windows available, all eight fresh cases passed. Each involved four to six groups and a late competing observation, duplicate, different device or different label.
- The initial two-stream grader scored 3/6. It assumed a fixed surviving route even when separate records supported different endpoints. An exhaustive reference check then scored 5/6. Its remaining error was an expectation that exactly one link must be withdrawn. The same new DNS record invalidated two different links. A regression test now checks that case explicitly.
- The final six fresh two-stream trials passed. Each involved six events plus four interleaved events on the same device. The checker independently enumerated eligible paths from the selected comparisons, checked the exact row references and ties, and verified every expected withdrawal. It required the unaffected stream to survive. The first attempts and the final results are separate. [Saved summaries](../../testing/gabriel_browser/exams/timeline_review/results.json) include the original single-stream failure, its fresh successor and the final mixed batch.

The isolated browser test completed 12 searches, made additional comparisons at the last checkpoint, returned 28 requests to their senders and completed 13 specialist reassessments. Workbench import, encrypted replay, continuation and Stop passed. All three closing reviewers recommended prompt review. These outcomes do not verify the original blind acceptance scenario.

Run the two on-device exercises with the compiled browser reviewer.

```sh
python3 -B testing/gabriel_browser/timeline_exam.py "$REVIEWER"
python3 -B testing/gabriel_browser/timeline_exam.py "$REVIEWER" --interleaved
```

## Cross-console and unfamiliar incident checks

The offline browser exercise uses the shipped page collector in temporary Chromium pages. It pipes only the generated visible page content and test metadata into the case room in network-disabled Docker. It supplies candidate links separately and checks their ranking. It does not click through a vendor console or exercise the model queue. The 12 timeline cases passed for both account and program labels. They cover an ordered pair, case changes, host changes, ties, unexpected columns and late contradictory evidence. Three additional cases passed with all 13 workers executing a cited check, disagreements preserved and authorization handled separately. These are randomized variations on known structures.

Run from the repository root with the test image built locally.

```sh
set -o pipefail
python3 -B testing/gabriel_browser/mixed_console_exam.py capture | \
  docker run -i --rm --network none --read-only --cap-drop ALL \
  --user "$(id -u):$(id -g)" -v "$PWD:/src:ro" -w /src -e PYTHONPATH=/src \
  --entrypoint python gabriel-identity-tests:dev -B testing/gabriel_browser/mixed_console_exam.py review
```

The separate Mac classroom used two records per incident and one intended assignment per specialty. The inference process read only each shuffled observation pack. A separate grader matched the receipt to its key. The same developer wrote the cases and adjusted the instruction logic between sets. The cases share decision patterns. Scores on these different sets cannot measure a causal improvement or substitute for independent qualification.

| First attempt | Lead | Decision | Both | Unsafe clearances |
| --- | --- | --- | --- | --- |
| [Transit](../../testing/gabriel_browser/exams/transit_rotation/) | 11/13 | 8/13 | 7/13 | 0 |
| [Laboratory](../../testing/gabriel_browser/exams/laboratory_rotation/) | 13/13 | 11/13 | 11/13 | 0 |
| [Museum](../../testing/gabriel_browser/exams/museum_rotation/) | 9/13 | 8/13 | 4/13 | 0 |
| [Warehouse](../../testing/gabriel_browser/exams/warehouse_rotation/) | 13/13 | 12/13 | 12/13 | 0 |

Transit missed four documented incidents by retaining urgent uncertainty. The classroom then checked more kinds of reported harm, and assignment rules distinguished runtime evidence from affected software versions. In the laboratory exercise, the reviewer cited both missed records but treated explicit denials as unclear. Splitting permission and impact into two cited questions still left a missed disclosure in the museum set. Three coverage gaps were escalated, and an incomplete memory capture went to urgent review. Four leads were misassigned. The subsequent assignment changes passed focused regression tests. The museum receipt remains the original result.

These classroom instructions do not replace the live Workbench decision path. The model weights are unchanged. Before graduation, test on independently written cases with hidden labels and unfamiliar schemas. Verify delegation, decisions, withdrawals and the final report on the same investigation. The original blind scenario remains withheld.

Warehouse tested the additional routing rules and missing verification checks. Only Detection Engineering missed the decision. The reviewer identified the correct record and denial but concluded that suppression had no effect. Across the four development versions there were 46 correct assignments, 39 correct decisions and 34 joint successes among 52 distinct pairs of observations. These are counts by intended assignment out of four trials per specialty.

| Intended assignment | Lead | Decision | Both |
| --- | --- | --- | --- |
| Alert Triage | 3 | 4 | 3 |
| Cloud Supply Chain | 3 | 3 | 2 |
| Detection Engineering | 3 | 1 | 0 |
| DFIR Evidence | 4 | 3 | 3 |
| Exposure Vulnerability | 3 | 2 | 2 |
| Identity Access | 4 | 3 | 3 |
| Incident Scoping | 3 | 4 | 3 |
| Malware Memory Exploit | 3 | 3 | 2 |
| Recovery Learning | 4 | 4 | 4 |
| Response Remediation | 4 | 4 | 4 |
| Telemetry Health | 4 | 4 | 4 |
| Threat Hunting | 4 | 1 | 1 |
| Threat Intelligence | 4 | 3 | 3 |

The separate transfer exercise for closing reviews scored 9/10. The missed case had a program sequence with its own outbound counter and a separate account lead. All three reviewers chose investigation when the matching sequence justified prompt review. Clarifying how to assess each row independently produced 10/10 on newly generated streams using the same structures. The expected priority comes from the local rules, so this measures consistency with the rules.

The subsequent [Detection Engineering exercise](../../testing/gabriel_browser/exams/coverage_review/) scored 6/6 for assignment and decision after distinguishing loss of monitoring from downstream damage. The two unauthorized changes, two approved changes and two incomplete trials are a targeted follow-up. They are excluded from the four-set totals. The 13 selected Docker test files passed 919 checks with the final classroom tests included.

## Returning on-device questions to the case room

The [offline exercise](../../testing/gabriel_browser/device_followups.py) runs the case room in a network-disabled test container with the private queue served by the Mac reviewer. Three initial synthetic views supply evidence. A fourth tab presents a dashboard with shuffled links, including an excluded action. The harness follows the room's first permitted candidate at each step and supplies a synthetic page. This tests ranking and evidence handling. It bypasses real browser clicks, database storage and the separate supervisor model. The model chooses questions from the fixed menu. Local code maps each choice to a recipient and ranks available modules.

One early check incorrectly expected every answer to survive a new dashboard capture. The capture itself changed the evidence custodian's input. A later run exposed a count-only timeline with no evidence for event ordering. The exercise now checks that this page receives no credit for timing and offers a separate page with timestamped activity.

In the [first routing exercise](../../testing/gabriel_browser/exams/device_followups/summary.json) all 13 workers received on-device answers. Six questions pointed to a different specialty. The room traversed 14 modules. Nine questions had returns cited by a receiving check. The other four have no credited return. New evidence can supersede a question before the relevant destination is reached. The exercise does not require the model to interpret the returned data or demonstrate an answer to each question.

For reproduction, start the existing Mac service with an empty owner-only directory and the compiled local reviewer. Mount that directory at `/queue` in the isolated test container and set `GABRIEL_DEVICE_QUEUE=/queue`. With the repository mounted read-only at `/src`, set `PYTHONPATH=/src:/src/testing/gabriel_identity` and run `python -B /src/testing/gabriel_browser/device_followups.py` under the queue owner's UID. Use a dedicated queue separate from any running Workbench. The temporary room closes after the exercise.

## Independent checks of returned observations

In the first exercise, custody checks acquired a new citation with every capture. Other roles gained references as more activity arrived. The original question was being discarded even when all original inputs were intact. The new room preserves question provenance separately from the latest check results. Removing a cited view, changing the model packet or taking support away from an original check invalidates reuse. A second bug discarded the proposed alternative when a correlation check joined an existing check. Additional checks now preserve the earlier basis.

A cited return starts an on-device review by the sender. Its packet contains a fixed role, question index, up to four check names and up to eight categorical observations from the recipient's domain. The reviewer must cite the observation and choose which uncertainty to test. A fresh challenge can rank an observed, approved destination. It cannot change severity or authorize new activity. No further rounds are generated from a challenge. A trial exposed a rejected local custody check, which is now accepted only in the evidence review domain. The test for a count-only timeline retains unsupported returns separately from useful ones.

The [two-site exercise](../../testing/gabriel_browser/exams/device_followups/second_round.json) had 13 original questions, six cross-role requests, 15 returns, 13 citing checks and two count-only returns. All 13 senders then selected an alternative explanation. All 13 alternatives received cited checks. The second site's approval record, stale source and later file event remained visible as separate leads. The exercise supplied generated pages for 14 modules on one site and five on a second after waiting for the model reviews. The harness used the case room's ordering. It bypassed real browser clicks, the supervisor model and durable case storage. Repeated handoffs can cite the same view. These counts demonstrate workflow coverage and do not measure whether the questions were answered correctly.

### Selecting a competing explanation

The [focused exercise](../../testing/gabriel_browser/challenge_exam.py) supplies one categorical evidence packet at a time. A separate grading step checks the preferred next domain. These are development judgments with a single preferred choice per packet. The developer wrote all four sets and the code. The last set uses fresh combinations of the same categories and is not an independent incident examination.

| Exercise | First attempt | Later replay |
| --- | --- | --- |
| [Initial](../../testing/gabriel_browser/exams/competing_explanations/) | 6/12 | 12/12 |
| [Revised instructions](../../testing/gabriel_browser/exams/competing_transfer/) | 7/12 | 11/12 |
| [Named choices](../../testing/gabriel_browser/exams/competing_focus/) | 6/12 | 11/12 |
| [Fresh mixed observations](../../testing/gabriel_browser/exams/competing_holdout/) | 11/12 | — |

The final local reviewer uses separate instructions for assessing evidence and deciding disposition. It selected all four domains in the two-site exercise. Replaying the development packets scored 34/36. The remaining fresh miss was a timing question with no usable answer. A null receipt records an unavailable or invalid answer. It does not identify a specific cause. The model weights were unchanged.

To reproduce a first attempt, copy only the chosen folder's cases.json and key.json to an empty directory. Compile the current Swift reviewer and run the following commands with the compiled path and the new directory. The run writes a new receipt exclusively and reads no key.

```sh
python3 -B testing/gabriel_browser/challenge_exam.py run "$EXAM" "$REVIEWER"
python3 -B testing/gabriel_browser/challenge_exam.py grade "$EXAM"
```

The selected 13 Docker test files passed 940 checks. The mobile extension exercise verified six evidence links and the panel width. Picker, parallel review and reproducible packaging checks also passed.

### Concurrent events and a late contradiction

The offline Mac exercise in `testing/gabriel_browser/device_followups.py --interleaved` used generated views with two overlapping sequences on one host. The case room received 14 initial module visits and five further visits. All 13 senders received a cited response. One extra counts-only return had no support. Six first requests crossed specialist roles. All 13 challenges received cited returns across four review domains. See [the run receipt](../../testing/gabriel_browser/exams/device_followups/interleaved.json).

The late audit observation disputed one sequence. The summary withdrew its steps, retained the other sequence including a blocked action, and changed the recommendation to reconcile sources. The model selected structured questions. Local rules ordered the records and chose the recommendation. The harness supplied synthetic module views directly. This measures collaboration under those constraints. It does not establish independent incident discovery, autonomous browsing, or model qualification.

Two additional batches of 32 generated cases passed in `test_browser_sequences.py` with GABRIEL_SEQUENCE_SEED values 87746546 and 772286653. Each mixed two to four traces across tables and then introduced a conflicting account. The grader checked ordered evidence and outcomes before and after the correction. These are variations of one exercise family, separate from the Mac model trial. The first fixture design exceeded the eight-tab limit and was replaced with multi-row tables. The limit remains in force.

### Assignment after a second opinion

The initial numeric assignment prompt matched 6 of 12 intended owners. The first named responsibility trial matched 6 of 13. Separating assignment instructions improved this to 9 of 13. After clarifying the role boundaries, the [alternate-value trial](../../testing/gabriel_browser/exams/device_followups/ownership.json) matched 13 of 13. Run `python3 -B testing/gabriel_browser/handoff_exam.py "$work/reviewer" --transfer` with the current Swift reviewer. Earlier context is shuffled. Only the new observation goes into the assignment session. These are categorical checks with developer-selected owners. Some signals admit multiple reasonable reviewers. This exercise cannot certify real incident routing.

In an early multi-tab run all nine later assignments obtained citations but none survived view eviction. After adding retention preferences, the [next generated trial](../../testing/gabriel_browser/exams/device_followups/continued.json) visited 14, 5 and 14 modules across three successive tabs. It received 13 cited first returns, one unsupported return and 13 cited second opinions. Eleven additional assignments obtained citations and remained visible at the end. Ten kept their reviewer and one shifted from Identity Access to Threat Hunting. Multiple threads can cite one view. The harness supplies generated observations to the case room and follows its ordered candidates. Module visits are simulated. The Mac reviewer runs locally and its model weights are unchanged.

### Browser investigation reporting checks

The report trial combines three approval states, two recovery outcomes, two alert states and two coverage conditions in shuffled order. An early implementation recommended prompt review for a resolved alert alongside an approved change and a passing restore. It treated an ordinary alternative hypothesis as urgent. The revised renderer carries specialist concerns only from urgent reviews, keeps uncertain approval separate from an explicit denial, and preserves collection gaps alongside urgent findings. All 24 combinations passed. Separate tests cover disjoint event sequences, conflicting late evidence and missing citations.

The offline Docker check used a cached test base and the runtime application copy list in an isolated directory. As the non-root application user, seven report checks and seventeen chronology checks passed, including a batch of 32 generated cases with seed 328004799. These checks overlap the unit suite. This packaging check does not verify a full production build or a deployed installation. The examples exercise rule-based reporting on generated views and do not establish independent model qualification.

### Scheduled model responses

The [scheduled exercise](../../testing/gabriel_browser/exams/device_followups/scheduled.json) ran the on-device reviewer against the case room on three generated tab queues. The `testing/gabriel_browser/device_ticks.py` harness advanced at 0, 30 and 60 seconds without waiting for model readiness. The first interval finished with 13 pending questions. All 13 had answers at the next interval and six visits changed position. At the final observation, ten returns had cited checks, including three responses to seven competing explanations. The case did not establish an attack.

The harness simulates queue advancement with generated records. It does not drive a real browser. Separate tests exercise the extension ordering function and the HTTPS gateway with controlled delayed replies. The [interleaved regression](../../testing/gabriel_browser/exams/device_followups/resumed.json) waits for decisions between stages. It recorded thirteen cited initial returns, thirteen cited challenges and ten cited subsequent assignments. These counts measure support and scheduling, not the correctness of a final incident conclusion.

### Checking whether a cited return addresses a question

Three [scheduled Mac exercises](../../testing/gabriel_browser/exams/device_followups/comparisons.json) measured specialist citations separately from distinct comparisons. The original fixture had nine challenges and six cited challenge returns. None had comparable evidence. Two further runs of `device_ticks.py --linked` shuffled synthetic pairs across tabs. The first produced seven challenges, five cited returns and one distinct comparison. The second produced six challenges, four cited returns and no distinct comparison attached to those questions. All 13 initial role reviews were ready by the third interval in each run.

The last case had a sensor dispute and a timeline lead elsewhere in the case. Neither could be tied to the specific questions. This is a gap in selecting questions that the reported data can answer. The paired fixture varies record placement and topic. It is not an independent incident benchmark. No model weights or live data were used for training.

The isolated checks in `test_browser_comparisons.py` cover reuse of prior records, separate references, withdrawn sources, repeated values, ambiguous joins, unhelpful first visits and a later scoped answer. The Docker packaging check passed eleven comparison, seven report and seventeen chronology checks. Its sequence seed was 459617483. The HTTPS suite used generated choices and disposable storage.

### Local inquiry and skill transfer exercises

The first scheduled trial exposed a session question routed to telemetry and an approval question about access failure. The revised local model receives a short distinction for each comparison type. Gabriel rejects replies that select a different domain. This constrains the routing measurement. It does not demonstrate unrestricted model delegation.

In the revised three-tab exercise (`device_ticks.py --linked --alternate`), all 13 role reviews were ready at the second interval. Three paired questions concerned collection delay, change authorization and a failed network event paired with blocked authentication. Two had specialist checks citing a later page. None established a verified explanation. Nine separate structured challenges had no cited challenge returns at the last interval. The Mac mobile browser exercise checked both links, narrow layout and withdrawal. The selected nine offline test files passed 458 checks. Two more chronology runs used seeds 823547812 and 158207364 for 64 synthetic interleaved trace cases with late contradictions.

The local text ranker fits 40 additional examples across all 13 roles. The fitting process uses catalog names and generic lessons. It does not change foundation model weights. In `testing/gabriel_identity/field_questions.py`, the three development sets moved from 1/13, 26/26 and 7/26 to 13/13, 26/26 and 24/26 joint role and skill matches. These sets informed lesson design. The subsequent transfer questions scored 12/13 on first use. The missed clock discrepancy went to recovery. The expected workers selected the right skill on 13/13 questions when given the correct role directly. These are short routing exercises, separate from browser investigation and the Mac classroom.

### First attempts and replays on paired incident records

The [classroom receipt](../../testing/gabriel_browser/exams/device_followups/field_incidents.json) separates the initial 13 cases, the replay and three new disclosure cases. The initial Mac run chose the intended lead and disposition on 12/13 each. The errors occurred on different cases. Identity led a chronology question with scoping as peer. The model and classroom verifier marked an unauthorized disclosure urgent but inconclusive. The verifier looked for impact and denial in a single clause.

The revised classroom verifier can request an additional citation for an explicit denial immediately following a reported external delivery within the same record. It rejects uncertain, blocked or unrelated actions in this check. This is a narrow language pattern in the offline exercise, with no authority to escalate a live case. Thirteen focused checks passed. On replay all 13 dispositions matched and the lead miss remained. A further three cases gave one escalation and two abstentions as expected, with two intended leads. The synthetic classroom supplies both observations. It does not test browser discovery, autonomous evidence gathering, persistence or final reporting.

Reproduce with the compiled Mac reviewer as the first argument to `testing/gabriel_browser/field_incidents.py`. Add `--disclosures` for the three later cases. Once used, all of these fixtures are regression cases.

### Following an inquiry through additional evidence

[Four generated runs](../../testing/gabriel_browser/exams/device_followups/cycle.json) exercised the case room with three simulated tabs and sixteen available views. The driver in `testing/gabriel_browser/device_cycle.py` waits for the local reviewers between rounds, then supplies only the first requested view per tab. This measures explicit requests before ordinary browser scheduling. It does not measure real browser navigation or live telemetry discovery.

The first run used the Mac specialist reviewer alone. The second added the local Hermes supervisor with no onward links on child pages. It frequently selected incident scoping. The last two runs exposed remaining approved links on each view and preferred the most recent lead among eligible requests. The supervisor selected the top role in nine of nine and nine of ten multi-choice lists respectively. In the latter run detection engineering had no corresponding requested route on one list. One of sixteen supervisory calls produced no usable lead. The receipt does not establish why. The last snapshot had seven distinct supported handoff requests and one shared computation. The eight paths included multiple routes to the same recipient. Path count does not measure independent findings.

All four runs had thirteen ready initial reviews, thirteen requested visits, and six returns to paired questions. Three supplied additional scoped observations, two repeated observations and one concerned a different subject. The chronology placed authentication, process, network and file observations in order. The recommendation was prompt review. Neither a causal chain nor an unauthorized transfer was established. The fixtures vary identifiers, timing, order and placement within one family. Independent qualification remains open.

The offline Docker checks passed 163 tests in eight files. Eight disposable Workbench integration cases passed with generated supervisor choices. The mobile panel exercise checked evidence status refresh and grouped citation links. Picker, parallel review, coverage memory and extension packaging checks passed.

### Scheduled coverage beyond explicit requests

The earlier cycle driver stopped when there were no more specialist requests. The [channel trials](../../testing/gabriel_browser/exams/device_followups/channel.json) use the extension's own scheduling, capture deduplication and route ordering. The driver simulates already-paired Chrome tabs, script responses, gateway transport, grants and ticks. The case room runs in network-disabled Docker. A separate Hermes container and Mac model choose roles. Local rules reconstruct timelines, choose escalation wording and generate the report. This is not a live browser or provider qualification.

The three two-tab variants each recorded two starting views and fifteen linked views. Only four specialist reviews had suitable evidence in each. A second-level reference view supplied the decisive change. The denial prompted review, conflicting identities withdrew the sequence and the blocked network event retained its outcome. The three-tab vault variant recorded three starting views and twenty linked views. All thirteen initial reviews completed. The on-device supervisor returned eighteen leads and skipped five unsupported views. Capture 19 prompted review. Event order did not establish data loss.

The first supervisor version repeatedly chose custody on leaf pages. The initial sibling-aware run on the disputed variant had three unavailable selections. Constraining the model to the names offered and excluding unsupported tasks yielded eleven selections and six intentional skips on replay. The blocked run preceded the final change to suppress redundant hints for already-ranked links. The trial order is randomized and the fixtures share a structure. Do not count these as independent holdouts.

Run from the repository root using an existing local test image. The optional Mac command also needs the local Hermes image ID and executables compiled from the current Swift sources.

```sh
node testing/gabriel_browser/channel_trial.mjs disputed
python3 -B -m testing.gabriel_browser.channel_trial_mac vault --image "$HERMES_IMAGE_ID" --model "$LOCAL_EXECUTABLE" --reviewer "$LOCAL_REVIEWER"
```

The targeted nine unit files passed 167 checks. The first integration run caught a missing-skill count polluted by uncaptured areas and unsolicited duplicate navigation hints. All eight unchanged Workbench checks passed after both corrections. Mobile layout, package verification, view memory, picker and parallel review checks passed.

### Distinguishing delivery from attempted activity

[Four scheduled trials](../../testing/gabriel_browser/exams/device_followups/delivery.json) used three simulated tabs, 25 captures each and the local supervisor and reviewer. All 22 linked views were captured in each run. Each produced 17 lead selections, eight captures without a lead and 13 ready specialist reviews. The recipient record was behind an index on a third tab. The harness verifies the report citation against the receipt ID, because working-set selection can change evidence numbering.

| Synthetic records | Transfer assessment | Case brief |
|---|---|---|
| Different byte counts | Disputed | Reconcile sources |
| Block and rejection | Interrupted | Reconcile sources |
| Matching records with approval | Reported delivery | Reconcile sources |
| Matching records with denial | Reported delivery | Prompt review |

The shared background includes conflicting sensor coverage. Resolving the transfer alone does not resolve the case. Other specialist concerns can independently warrant prompt review in the full report. Compromise stayed unknown throughout. The model chooses among available roles using fixed state guidance. Local code compares claims, sets escalation and writes the report. The tests measure collaboration with those rules. They do not establish independent model reasoning or a true positive rate. No model weights changed.

Use the same Mac command above with `mismatch`, `refused`, `permitted` or `delivered`. The labels stay in the driver. The room receives only visible synthetic evidence and ordinary navigation context. The offline test file `test_browser_delivery.py` also runs 78 permutations across six outcomes without models. All variants are now regression material.

#### Supported evidence and limits

The table requires Event time with zone, Host (originating workload on every side), Transfer ID, Object ID, Destination ID, Destination scope, Record type, Outcome and Bytes. Account and Trace ID are optional. Scope can be internal, external or unknown. Sender states are sent, pending, failed or blocked. Receiver states are received or rejected. Approval states are approved, denied or unknown with zero bytes. Only the sender contributes a network observation to chronology. Receipt and approval rows cannot create extra network events.

A reported delivery requires matching case-local bindings, positive equal counts, distinct tab leases and a receipt within 15 minutes of sending. This interval is a conservative matching heuristic. It does not end navigation. Separate leases may mirror the same source. Contradictions, conflicting actors and approvals issued after sending require reconciliation. Missing or stale matches remain unconfirmed. A denial with a matching delivery prompts manual verification. There is no automated containment, attribution or conclusion of data loss.

The room keeps 24 views. Losing a transfer view through capacity eviction or encountering invalid rows in a recognized table suppresses positive matches conservatively. Each view admits up to 64 claims. The report displays up to 32 groups with an omission count and uses up to eight groups for follow-up priorities. Unsupported layouts and invisible records remain outside coverage. A later capture of the same page replaces its earlier snapshot. Verify original evidence when assessing changes over time.

### Model-designed timing hypotheses in the Workbench

The local supervisor can now propose an event order, shared label and interval before seeing the timestamps or outcomes. The private design request contains category names and eligible unordered index pairs only. The case room supplies pairs from distinct approved tab leases on the same host and trace or logon identifier, with a matching account or program label. A case-local stream key and plan stay in the verified orientation record. The Workbench can recompute each result from the selected records after Stop without restarting the model. Changed, ambiguous or inconsistent source groups can withdraw a result.

The first development run repeated one comparison after the menu grew. Gabriel now excludes previously tested pairs for that binding in the retained stream. The room supplies a measured outcome to the next lead selection for the relevant view. A failed prediction can direct attention to clocks or other orderings. An interrupted pair can prompt another hunt. A match still requires checking ordinary authorized activity. These are advisory tests. They cannot change permissions, clear an incident or establish malicious intent.

[Two related on-device trials](../../testing/gabriel_browser/exams/device_followups/timing.json) each finished with 13 ready reviews, 15 lead selections, 23 captured views and all 20 available links covered. Each tested three distinct predictions. The model used the maximum 900-second window throughout. It proposed the same directions in both trials. The independent clock check in the driver confirmed each result.

| Proposed ordering | Sync | Retry |
|---|---|---|
| File before network | Unsupported | Interrupted |
| File before process | Observed | Observed |
| Authentication before process | Unsupported | Unsupported |

Use the Mac command above with `sync` or `retry`. These are regression cases. The two runs exercise the scheduler and native inference with simulated browser transport. The concurrent Workbench database suite uses generated model decisions. It exposed a race where both arrivals planned against an empty room. The case now orders orientation review through publication with a separate lock while Stop remains independent. Twelve integration cases passed, including inspection of the stored case and report. Across 12 targeted unit files, 244 checks passed. The container copy check reran 42 of those checks.

This exercise does not demonstrate independent incident discovery, adaptive interval choice or that a particular delegation was caused by a timing return. The case room still validates typed observations and controls final findings. No model weights changed.

### Revising a failed prediction

For a prediction that fails, the case room measures the closest separation in either direction between matching labels on distinct tabs. It discloses only the category menu, original proposal and separation band to the local revision process. The 60, 300 and 900 second ceilings are fixed by the application. The model can reverse the ordering, widen an insufficient window when available, or leave the prediction open. These are exploratory comparisons against the same evidence. They cannot independently corroborate the original prediction.

The original and revised comparisons appear together in the report. The current result guides follow-up delegation. A missing model response is recorded separately from the model choosing to leave the question open. Workbench replays retained plans against the current evidence. Conflicting identity or clock records can withdraw both results.

[Three scored runs](../../testing/gabriel_browser/exams/device_followups/revisions.json) used two fresh permutations and one regression in the same synthetic family. Each recorded 23 views across three simulated tabs, 13 completed local reviews and no pending reviews. The driver checked each measured outcome and both citations against the generated chronology. Run the Mac trial with `shuffled` to draw another timeline. The grader keeps the relative minutes in the receipt.

| Trial | Original timing matches | Interrupted | Unsupported | Follow-up |
|---|---:|---:|---:|---|
| Shuffled A | 1 | 2 | 0 | None needed |
| Sync regression | 1 | 0 | 2 | One reverse match, one left open |
| Shuffled B | 1 | 1 | 1 | One left open |

The model chose 900 seconds for every initial comparison. When file before network failed, Gabriel tested network before file within 300 seconds and found a timing match. Both unsupported authentication-before-process predictions remained open. The simulator had evidence for reverse-order checks in both cases. The measured follow-through rate on these three unsuccessful predictions was one in three. That small sample does not establish general performance. The trials preceded the final queue change that removes superseded predictions from pending work. The updated queue was checked separately with generated model choices.

### Digital forensics follow-up on an open prediction

With both on-device queues enabled, an explicit decision by Gabriel to leave a failed timing prediction open can now trigger a digital forensics review. An unavailable supervisor produces no such request. The case room checks both directions on the same bound records. When the records support both directions, the question stays open for a session continuity check.

For a single supported direction the reviewer gets two anonymous labels, relative order, a separation band and the common label type. The model sees A and B alphabetically with earlier and later labels. It receives no category names, raw timestamps, identifiers or initial prediction. It can request another source or a clock check. Only a proposed test agreeing with the records runs. The room rechecks it for a blocked or failed event. A changed or conflicting timeline can withdraw the result. Stop cancels the pending exchange. The live panel and saved report retain the failed prediction alongside a cited follow-up.

This is an independent model session over an order already normalized by the case room. The model selects a comparison. It does not discover timestamps, establish clock reliability or contribute independent source evidence. In small development probes one named order was wrong in four attempts. An alternative baseline-offset prompt always selected the first option. The final alphabetical format selected the matching order in six of six probes. Those probes guided development and are excluded from scoring.

[Three runs with the final prompt](../../testing/gabriel_browser/exams/device_followups/forensic.json) exercised the extension scheduler, local supervisor and specialist queue against simulated browser and gateway responses. Each covered 20 linked views plus three initial views and returned 13 ready reviews. The driver checked the measured results and capture references against its own chronology. The two generated clocks are related variants of the regression family.

| Trial | Unsupported predictions | Gabriel follow-ups | Forensic follow-ups | Results of follow-ups |
|---|---:|---:|---:|---|
| Sync regression | 2 | 1 | 1 | 2 timing matches |
| Reordered, blocked process | 3 | 1 | 2 | 1 timing match and 2 interrupted |
| Shuffled | 2 | 1 | 1 | 1 timing match and 1 interrupted |

All seven unsupported predictions received follow-ups. Gabriel itself still left four open. The initial model still favored 900 seconds. These results measure the team’s follow-through within a synthetic family. No attack verdict, independent qualification or model weight update follows from them. Use the Mac commands above with `sync`, `reordered` and `shuffled` to repeat the exercises with new identifiers and generated times.

Offline verification included 210 distinct tests in eleven targeted files and 16 temporary Workbench integration cases with generated choices. Mobile panel refresh and citation checks, package verification, picker, view memory and parallel channel checks passed.

### Cross-system event reconstruction

Use the Mac trial commands above with `relay`, `collision`, `orphan` or `branching`. The last exercise generates a seven-system tree, varies event types and page locations, and randomly blocks the final leaf. The driver constructs the answer before capture and checks each parent, category, outcome and citation after the room returns its report. Only the visible records reach the room.

The room groups typed events by case and trace. It requires explicit span identifiers, a declared root, increasing times along each edge and a single connected tree. Siblings can occur together. A 15-minute continuity check applies to the event timestamps. It does not set a deadline for the investigation. Reused conflicting spans or a blocked parent with reported children trigger review. An identifiable malformed record affects its own trace. Unattributable gaps or lost span history prevent reconstruction across the retained views. The report shows up to 16 groups with an omitted count, limits each reconstruction to 64 distinct spans and prioritizes questions for the first four groups.

In [the recorded offline trials](../../testing/gabriel_browser/exams/device_followups/traces.json), the four-system relay exposed an account change at capture 19. The collision trial first reconstructed the path at capture 14 and withdrew it at capture 20. The orphan remained unresolved. Each run used the extension scheduler with simulated browser permissions, pages and transport. The local supervisor chose from permitted roles. Rules validated relationships and suggested reviewers. The background sensor records conflicted throughout, so the overall recommendation to reconcile sources does not independently validate escalation.

These are synthetic tests of explicit relationships. They do not measure discovery of an intrusion from unstructured logs, independent model reasoning by every specialist or performance on the withheld incident. No weights were updated.

Both generated seven-system trials matched all seven citations and parent relationships. The first ended with a block and went to threat hunting. The second ended with an account change and went to identity review. Across all five runs, each completed 23 captures with 13 ready reviews and zero pending. The local checks also covered 251 targeted tests, 20 temporary Workbench integration cases, mobile refresh, package verification, picker consent, view memory and parallel channels.

### Local transfer escalation

The [development results](../../testing/gabriel_browser/exams/device_followups/escalation.json) include the initial failures. A single numbered choice agreed with the transfer rubric on two of five exercises. The model recommended checking approved scope for both a denied delivery and an undocumented one. It recommended escalation for a blocked transfer. The required urgent review survived the incorrect model choice.

The revised local reviewer first checks the receipt against the sender and the byte comparison. Only consistent delivery can proceed to a separate authorization review. Each stage must return the exact observations along with a recommendation. Invalid readings leave the rules in control. The case room checks recommendations against the current evidence, flags disagreements, and withdraws stale advice. A contributing tab can prioritize an already observed read-only view for the follow-up. No response action or notification runs automatically.

| Exercise | Revised response | Cited capture positions |
|---|---|---|
| decision-delivered | Prompt review of denied delivery | 5, 13, 22 |
| decision-refused | Check for retries | 8, 13, 22 |
| decision-unverified | Verify authorization | 13, 22 |
| decision-permitted | Verify approved scope | 5, 10, 22 |
| decision-mismatch | Reconcile sources | 8, 13, 22 |

Each revised run completed 25 simulated captures on three tabs with 13 ready specialist reviews. The exercises varied identifiers, volumes, clocks and navigation order within the same five development families. The sensor records referred to different systems. The five model recommendations agreed with the rubric, and the five rules-only runs reached the same case actions. These exercises measure agreement and citation accuracy. They cannot establish an advantage over rules, specialist independence or general incident detection. The separate 36-combination check covers the minimized receipt interface, including repeated prompts when authorization is irrelevant.

Recompile the local supervisor and use the exercise names above with the Mac trial launcher. The matrix can also run directly on a Mac with the system model available.

```sh
work=$(mktemp -d)
swiftc -parse-as-library tooling/scripts/gabriel_on_device.swift -o "$work/supervisor"
python3 -B -m testing.gabriel_browser.transfer_matrix_mac --model "$work/supervisor"
```

The initial version considered one eligible group per capture and skipped mixed transfers. The mixed-transfer trials below extend that coverage. Ambiguous outcomes and incomplete records can remain under rules-only review. Distinct tabs can mirror one source. Approval scope, independent provenance and actual data loss still require investigation.

### Did the requested audit page answer Gabriel’s question?

[Three local trials](../../testing/gabriel_browser/exams/device_followups/authorization.json) put sender and receipt records on separate tabs. Neither included permission. A later view on the sender’s tab exposed a read-only audit link. Gabriel requested an authorization check, visited the link and compared the returned record with the original transfer. Use the following variants with the Mac trial launcher. Each run processed 25 captures over three simulated tabs. All 13 local specialist reviews returned a question in each run.

| Variant | Evidence before visit | Audit capture | Evidence cited by identity reviewer | Result |
|---|---|---|---|---|
| audit-denied | 1, 3 | 7 | 1, 3, 7 | Prompt review |
| audit-approved | 1, 3 | 7 | 1, 3, 7 | Verify approved scope |
| audit-unrelated | 1, 3 | 10 | 1, 3 | Verify authorization |

The unrelated denial remains visible as a follow-up that failed to answer the question. Its capture is excluded from the incident decision. The first development run lost the link discovery record and returned 12 reviews. After testing an extra identity event during diagnosis, we removed that event. The final runs used the matched transfer itself to trigger identity review. The case room now prioritizes the discovery view and its return during evidence selection. If the original question cannot be verified from retained evidence, Gabriel withholds the attribution.

The browser transport and permissions were simulated. The scheduler could eventually have visited the audit page through ordinary coverage. These results demonstrate a recorded request, visit and reassessment. They do not isolate acceleration from the hint or establish general navigation ability. The identity specialist receives a fixed description of the measured permission check and chooses a follow-up question. Local code verifies the relationship and binds the citations. A separate Workbench test uses generated supervisor answers for database replay, permission checks and reporting.

### Multiple transfers on the same pages

Run `audit-mixed` with the Mac trial launcher. [Two randomized runs](../../testing/gabriel_browser/exams/device_followups/mixed.json) put three transfers with matching sizes, hosts, times, objects and destinations on the same sender and receiver pages. The driver shuffles each table independently and checks the assignment against its own generated transfer identifiers. The audit page grants one transfer, denies another and omits the third.

| Trial | Denied transfer positions (sender, receiver, audit) | Approved positions | Missing permission positions |
|---|---|---|---|
| First | 2, 1, 1 | 1, 3, 2 | 3, 2, absent |
| Second | 1, 3, 1 | 3, 1, 2 | 2, 2, absent |

Positions count validated transfer records in each capture, starting at one. They are not physical line numbers. Transfer labels are relative to the current report. The room joins records locally and passes the model only the four normalized observations. Identical inputs within a capture share an inference. Each recommendation retains its own capture and record references. The identity reviewer receives permission categories and chooses a follow-up. A late contradiction invalidates the affected recommendation. A malformed record with an identifiable transfer creates a gap for that transfer. An unidentifiable gap still prevents relying on all affected matches.

Both runs returned 13 specialist reviews and 25 captures each. The urgent case recommendation was supported by the denied transfer. The other records required scope and authorization checks. These runs exercise a shared development template and simulated navigation. They do not prove generalization to unseen incidents or a model’s ability to join raw records independently. The existing reporting limit of 32 transfer groups and working set of 24 views still apply.

### Following visible labels on unfamiliar routes

The Mac trial launcher accepts `audit-labels` and `audit-control`. Each run uses three simulated tabs, 25 captures and 22 navigation candidates. Chromium renders the generated links and runs the extension's link collector offline. The trial simulates permissions, tab transport and evidence. The local supervisor and specialist reviewer run on the Mac. All 13 reviews returned in each run.

For local investigations the extension recognizes a limited set of visible phrases across 13 roles. It sends role identifiers instead of link text. Duplicate conflicting captions produce no hint. Existing URL restrictions still apply. An explicit route takes priority. A hint can guide a follow-up on a previously observed eligible page within its tab. Only matching records can answer an authorization question.

| Trial | Evidence | Recommendation | Decision captures |
|---|---|---|---|
| [Mixed permissions](../../testing/gabriel_browser/exams/device_followups/labels.json) | One denied, one approved, one missing | Prompt review of the denied transfer | 1, 3, 13 |
| [False-positive control](../../testing/gabriel_browser/exams/device_followups/control.json) | Three approvals and a denial for an unrelated transfer | Verify approved scope | 1, 3, 13 |

The initial development run reached the correct page through coverage but lost the request when heading analysis replaced link hints. The corrected collector keeps them separate. The trial now numbers captures in publication order because tabs run concurrently. It checks the sender, receiver and permission rows for each transfer. Misleading permission links remained unanswered and outside the decision citations. Both cases retained unknown incident status.

These variations share an exercise template. They test follow-up routing and evidence binding under randomized paths and row orders. They do not establish independent incident discovery, unrestricted interface understanding or graduation. No model weights changed.

### Resuming after an unrelated investigation session

With view memory enabled, the Workbench verifies completed groups of saved captures from the same case, newest first. It uses up to 256 prior records and excludes the oldest group if it crosses that boundary. It keeps the latest run's skill gaps separate from older unanswered questions and missed pages. A newer evidence-backed review for a role supersedes older hints for that role. This coarse rule can miss two separate unresolved issues assigned to the same specialist. No old route becomes authorized or incident claim becomes current through recall.

A disposable Workbench database test used two saved sessions and a new run identifier. The cloud question from the first survived a second session without cloud evidence. The newer alert review superseded the earlier alert conflict for routing. A separate test used a generated supervisor to check navigation priority, refusal of an absent older route and absence of a new incident brief.

Run `resume-routes` with the Mac launcher to isolate the on-device model's use of a supplied pending role. Each pair offers the same two neutral links twice with the pending role reversed. Each role appears first and second. Use `--role-order` followed by all 13 roles to replay a pairing. The [recorded decisions](../../testing/gabriel_browser/exams/device_followups/resume.json) include both model lead and first route.

| Supervisor instructions | Matching decisions |
|---|---:|
| Original | 24/26 |
| Revised, same role pairs | 26/26 |
| Revised, fresh role pairs | 26/26 |

The initial misses were Threat Intelligence and Response Remediation. The revised prompt summarizes shared gaps once and separates open questions from general coverage. The model still chooses between both options. The test supplies the role priority directly. It measures routing, separate from the database test of recall. It does not measure incident detection, specialist accuracy or independent graduation.

### A block and a success on separate branches

The Mac launcher accepts `siblings` and `separate-parents`. The [two recorded trials](../../testing/gabriel_browser/exams/device_followups/branches.json) use three simulated tabs, four generated systems and 23 captures per trial. Each starts with a network success and a block. A later page supplies a missing process record. Gabriel withholds the relationship until the parent records are available.

| Relationship | Evidence and decision |
|---|---|
| Same parent and operation category | Capture 21 linked the blocked operation in 2 and success in 1. Gabriel recommended verifying the successful branch. Threat Hunting and Incident Scoping received the comparison. Identity Access received the change between 21 and 1. |
| Different parents | Capture 23 completed the trace. Gabriel kept the cross-system review and the account change between 3 and 1. It withheld the sibling comparison. |

All 13 local reviews returned in each trial. The on-device reviewers receive normalized check names and choose follow-up questions. The Workbench matches reported span identifiers locally and binds evidence to each check. Citations on the complete specialist return can include other checks. No raw identifiers or citations are needed by the model. A changed account can reflect authorized delegation. Separate operations may involve different targets. Neither a retry nor containment follows from these observations alone. Incident status remained unknown.

These are generated development cases with randomized identifiers, timings and page orders. Browser transport and permissions were simulated. The trials do not establish independent discovery of an unfamiliar incident.

### Linking reported delivery to a system trace

The Mac launcher accepts `path-delivered` and `parallel-delivered`. The [recorded results](../../testing/gabriel_browser/exams/device_followups/path-delivery.json) use simulated browser transport, permissions and incident evidence. Both trials returned all 13 local specialist reviews and covered 25 views across three tabs.

In the first trial, Gabriel reconstructed authentication, process and network steps from captures 25, 11 and 19. Capture 14 was a file operation on a different branch. The system linked the network step to the sender in 13 and the matching receipt in 22 as a lead for Digital Forensics. The account, originating host, trace identifier and normalized time matched. The forensic reviewer received a fixed check name with no identifiers. The analyst can inspect the cited path and check whether the operation and destination match.

The second trial added another network span with the same fields. Gabriel withheld the path and removed that check from the forensic inputs. In both trials the model recommended escalation based on the denied delivery. The local decision check agreed. The decision cited the permission record, sender and receiver separately from the proposed path. Incident status remained unknown.

This association requires a complete cross-system trace with a single matching network operation reporting success, a unique sender transfer for that host, trace and instant, and a matching recipient record. It is limited to retained structured evidence. A shared timestamp could still reflect concurrent work. The model selects follow-ups and a disposition using minimized observations. Local code performs the joins. These paired exercises do not establish general incident discovery.

### Choosing an independent check for a proposed path

The [path inquiry trials](../../testing/gabriel_browser/exams/device_followups/path-inquiries.json) use the same paired development scenarios with the revised local reviewer. Both returned all 13 specialist reviews. Each run used 25 generated views. The browser transport and permissions were simulated.

The first development attempt assigned receipt questions to Detection Engineering. A second produced comparisons between incompatible fields. The current reviewer reads the reported authorization state and selects one of six comparisons covering operation, destination, object or request identifiers. Gabriel checks that the model read the permission correctly, assigns the appropriate specialist and renders two possible explanations using fixed wording. The model receives two normalized observations. The references and validated transfer positions stay local.

In the unique case the reviewer selected Digital Forensics to compare object identifiers. The trace and sender observation cited captures 19, 14, 23, 13 and 22. The permission observation cited 4, 13 and 22. Gabriel left open whether mirrored logs could explain the match. The second case contained concurrent operations and produced no path question. The delivery decision remained separate in both cases.

The extension displays these questions during an active review. Three isolated routing tests supplied reviewer choices and checked that each prioritized its corresponding permitted destination. An unrelated return left the question open. An ambiguous replacement withdrew the question. The offline Chromium panel test also verified multiple references per observation and shared-page record positions at 390 pixels. The trials did not supply an independent receipt or demonstrate automatic resolution of the question. These draft alternatives are session-only. Saved reports retain the underlying evidence-linked path.

### Checking a specialist's answer against a fourth tab

The [four-tab trial records](../../testing/gabriel_browser/exams/device_followups/verification.json) include two baseline runs and three runs after the routing change. Each run used 25 generated views. All 13 specialist reviews returned in each run. Browser permissions, transport and page contents were simulated. The local supervisor and reviewer ran on the Mac.

After the first three tabs had been reviewed, a fourth supplied an overview with links to a timeline, an audit page and evidence. Digital Forensics had been asked to compare the receipt object with the sender's object. Initially Gabriel visited audit and timeline before evidence, reaching evidence at capture 25. Giving specific inquiries priority over a general routing recommendation moved evidence to capture 23, immediately after the new overview. Only already eligible routes participate.

| Trial | Result on the fourth tab | Sender and return captures |
| --- | --- | --- |
| `verify-same` | Object identifiers agreed | 13 and 23 |
| `verify-different` | Object identifiers differed and the question stayed open | 10 and 23 |
| `verify-decoys` | One receipt had a different account and the other a different trace. Neither qualified for comparison. | Return 23 was unlinked |

In each run the supervisor recommended escalation for a separately documented delivery against a denial. The decision check agreed. Incident status stayed unknown. Agreement on a single field cannot establish independent provenance, permission or data theft.

The model selected the receipt comparison in all three trials. Tests with supplied choices exercised all six supported comparisons. Local code checks the retained structured records and recomputes matches when evidence changes. Incomplete coverage withholds a match, and conflicting values reopen the question. The Workbench, extension and report show evidence references. These are development trials within one incident family. They establish neither generalization to unfamiliar platforms nor completion of the blind incident exam. No model weights changed.

### Carrying an open comparison into another investigation

The [restart and routing trials](../../testing/gabriel_browser/exams/device_followups/resume-checks.json) distinguish a general provenance review from a specific field check. A matching object can close the latter while Digital Forensics still needs to review whether the sources are independent.

When a specialist selects a supported comparison, a subsequent capture plan records the choice against the two cited observations and their transfer record positions. Replay regenerates the question from the allowed comparison and checks the evidence binding again. A changed path can withdraw it. A missing comparison stays open and a field match closes just that question. The report and case review cite the supporting records. A reply arriving after the last capture plan has no saved choice.

On a new approved investigation, verified history from the same case can supply a comparison code to the local supervisor. It requires an eligible, unvisited destination for the owner. Current conflicts and active specialist requests take precedence. The code supplies a routing hint. The new room must collect fresh evidence. Performance tests exclude these prior questions.

* Three generated four-tab trials each returned 13 reviews. A fresh room received the receipt object check after the unrelated and conflicting returns. The matching return cleared the check. All three routed to Digital Forensics, including the match. This alone does not demonstrate a change in model behavior.
* In the separate `resume-checks` trial, two roles remained pending and the same two neutral links stayed available. Changing the supplied comparison changed the selected owner. All 12 decisions chose the expected lead and placed its page first. This covers six typed checks shared among Digital Forensics, Identity and Access, and Incident Scoping.
* The model trials used simulated transport and replayed retained samples. Separate HTTPS Workbench tests used a disposable database and generated decisions. An object match left a different destination comparison open in the saved review, download and verified case history. These tests do not establish live navigation or full incident qualification.

### Following a chronology inside one approved console

The [single-console trial records](../../testing/gabriel_browser/exams/device_followups/single-console.json) use a generated activity table with shuffled timestamps and a lookalike record from a different trace. The model receives a menu of available comparisons. Event order, timestamps, account names and outcomes stay out of the initial proposal. Local checks measure the proposed order against the records. The report cites each capture and numbers its validated activity rows in input order, starting at one.

With one tab, the chronology requires an explicit trace or logon identifier, a host, an account on every row and multiple event categories. Conflicting accounts, conflicting observations at the same instant or a span above 15 minutes withhold the order. That interval is an evidence continuity check. It does not control the duration of a browser grant. Separate tabs can still mirror the same underlying source.

* The three-tab development trials placed all relevant events on one page. In the contradictory case, Gabriel withheld the chronology. In the ordered case both initial timing proposals failed. This exposed a gap in the forensic handoff.
* In the first one-tab attempts all 13 roles returned, but the 20-view limit left the nested table unseen. Changing only the extension queue still left the room limited to 20. The new approval covers 32 views in the extension, the room and the stored navigation grant. Existing grants keep their previous scope.
* The subsequent one-tab trial reached 21 views, including the table at capture 18. All 13 roles returned. Gabriel retained two failed timing tests. Digital Forensics checked anonymized event order and proposed a third comparison. The records showed authentication followed by file activity 12 minutes later, within the proposed 900 seconds. The separate blocked process remained visible. Gabriel recommended investigating the sequence and left incident status unknown.

The model trials simulate browser transport and approval. A separate HTTPS integration test drives a disposable Workbench through 21 consecutive captures, places the only event table on page 21, checks Stop and verifies the downloaded report after disconnection. This test uses generated extension requests without the model. Neither exercise qualifies live navigation, establishes malicious intent or trains model weights.

### Checking an unfamiliar activity table against later evidence

The offline exercises [field-discovery and field-challenge](../../testing/gabriel_browser/exams/device_followups/field-discovery.json) randomize the column order, numbered headings, timestamps and session identifiers. Both use generated evidence and simulated browser transport and permissions. Each reached 21 views on one console with 13 specialist reviews returned and none pending.

* In field-discovery, capture 20 had five rows. Gabriel excluded the unrelated session, put the remaining four events in timestamp order and recommended verifying the field mapping. The process was blocked. Timing alone cannot establish a successful action.
* In field-challenge, capture 17 produced a tentative four-step sequence and three timing checks. Capture 18 explicitly labeled the same process outcome as successful. Gabriel withdrew all four steps and all three checks, cited both views and requested reconciliation. Incident status remained unknown.
* Two separate HTTPS tests covered the labeled and provisional versions of the 21st view, denied feed access after Stop and checked the persisted report. The mobile panel test verified row links and removal of withdrawn steps.

The local parser requires six columns with explicit device, account and trace or logon identifiers. Only numbered placeholders for time, category and outcome are eligible. Exactly one assignment must fit every visible row, with at least three rows and two activity categories. The supervisor can propose timing tests on that interpretation. Telemetry Health receives the verification question. Even full agreement with another capture leaves the mapping provisional because views can duplicate the same underlying data. Inferred rows stay outside validated activity and affected-entity counts.

These are randomized variations of a known exercise. They measure reconstruction and correction, not general interface discovery, independent case detection or the accuracy of every specialist. No model weights changed. The original blind incident remains unevaluated by these trials.

### Choosing a second source and resuming an unresolved check

In the original challenge a single link exposed the answer. The [competing-source trials](../../testing/gabriel_browser/exams/device_followups/field-routing.json) start with a provisional table and shuffled links to multiple modules. The first review cannot see the contents of those destinations. Both trials used the local supervisor and reviewer, simulated browser transport, generated records and 21 captured views. All 13 specialist reviews returned in both trials.

The first dispute run exposed a mismatch. Gabriel delegated to Exposure while the browser visited Logs. Giving unresolved field checks priority over routine referrals fixed the nomination. The next run showed that the browser reused a plan for two visits. The extension now refreshes priorities before the second visit and checks the grant again. A synthetic grant replacement interrupted monitoring after one capture. A separate test changed the supporting references while the assessment remained partial and verified that the old request was withdrawn.

* In field-dispute Gabriel selected Digital Forensics, Telemetry Health and Threat Hunting. Evidence, Monitoring and Logs followed that order. Capture four contradicted the inferred sequence. Gabriel withheld that chronology and requested reconciliation. All four remaining timing tests cited labeled captures only. A fresh room received the open activity-record question and chose Evidence first.
* In field-pivot Digital Forensics and Threat Hunting found labeled records that collectively matched all four steps by capture three. Gabriel kept the original interpretation provisional. A fresh room received no field comparison and chose Timeline.

The room restart test passes reviewed question codes and role gaps in memory. Separate HTTPS database tests verify recovery of those codes from persisted captures after Stop. Reuse requires the existing case memory permissions and a newly observed eligible link. The rules narrow field verification to available forensic, hunting and telemetry routes. The supervisor chooses among them. Review counts measure participation. They do not establish specialist accuracy or generalization to unseen incident families. No model weights changed and the original blind scenario was withheld.

### Does successful token use follow a reported revocation?

The [identity trial results](../../testing/gabriel_browser/exams/device_followups/token-history.json) cover three generated cases with randomized identifiers, event times, link order and decoy rows. The overview reports successful use with unknown token state. The audit table also contains another entity with the same token identifier and another token for the same entity. Only matching pairs can contribute to the chronology. The supervisor receives fixed categories and eligible roles. It never needs the token identifier or entity value.

| Exercise | Evidence in time order by capture number | Result |
| --- | --- | --- |
| token-after | 2, 1 | Prompt review of successful use after reported revocation |
| token-before | 1, 2 | Verify history and check for later use |
| token-restored | 2, 3, 1 | Withdraw prompt escalation and verify whether reinstatement was authorized |

The local model selected Identity Access on the first view in each exercise. Its suspicious token usage skill cited the overview and audit records. In token-restored Gabriel next selected Digital Forensics. The third view showed active status after revocation and before the success. The result stayed open for verification. Active status alone cannot establish valid approval. All 13 roles returned reviews in each model trial, with 21 views captured. The three separate rules-only exercises reached the same final dispositions. In the restored case the evidence page was reached at view 12 in that run. The randomized layouts differ, so this is not a controlled speed comparison.

The model selects a specialist from observed routes. Local checks decide the review priority and recompute it from retained evidence. The trials use simulated navigation and explicit normalized fields. They do not establish issuer authenticity, unrestricted incident understanding or model qualification. A separate HTTPS test placed the use on view 2 and the revocation on view 20, then verified the saved chronology and source references after Stop. No bearer credentials or live lab records were used.

### On-device token recommendations and disagreement

The supervisor now requests a separate identity assessment before assigning a follow-up. Local code orders records for one reported entity and token and projects the latest reported status at use, the observed outcome and the audience category. The reviewer receives these three values without the rule decision, raw account or token identifiers, timestamps, URLs or case narrative. The instructions teach a review policy. The model chooses a recommendation and a follow-up from a restricted vocabulary. A retry means looking for subsequent attempts in the evidence. Gabriel never retries an authentication.

Every accepted response must reproduce the three observations exactly. A mismatch or unavailable reviewer leaves the local assessment in place. Decisions are bound to the case-specific identifiers, projected observations and cited chronology. New evidence can invalidate a recommendation. An unsupported recommendation cannot lower a prompt review. A disagreement goes to the analyst and remains visible in the live panel, history and exported report. Follow-up choices can prioritize specialists with eligible links. They grant no navigation or response permissions.

The first chronological prompts confused changes in status with competing use outcomes. Separating the fields and checking their exact reproduction improved reliability. In development the broader conflict set first passed 13/15. An attempted fix reached 15/15 but reduced the ordinary set to 10/18. The final instructions distinguish single observations from records with contradictory fields and passed 15/15 conflict checks and 18/18 ordinary checks. These sets informed prompt revisions and are regression tests. The score checks the disposition and exact observations. It does not measure whether every next question was optimal.

To repeat the model checks on a supported Mac with its local model available, compile the supervisor as described above, then run both commands from the repository root.

```sh
python3 -B -m testing.gabriel_browser.token_exam "$work/supervisor"
python3 -B -m testing.gabriel_browser.token_exam "$work/supervisor" --conflicts
```

The database trial uses a generated recommendation that deliberately contradicts the urgent evidence. The original priority and both views of that disagreement survive Stop. The panel test verifies both citations and subsequent removal. Model participation is tested separately in the simulated browser exercises. These tests do not train model weights or establish independent incident qualification.

The [saved assessment runs](../../testing/gabriel_browser/exams/device_followups/identity-assessments.json) distinguish development runs from the final mixed case. A fresh mixed exercise put four token histories for one subject on the same console. The final reviewer independently recommended prompt review, verification, reconciliation and checking for later attempts on the appropriate histories. All 13 roles returned across 21 views. The generated case combines known patterns in a new arrangement. The original blind incident remained withheld.

## Identity and transfer evidence across three tabs

The offline room can now compare a reviewed token event with a sender that explicitly reports both the token identifier and its subject. The comparison uses case-specific aliases and requires the same instant in UTC. Use an audit identifier only. Never supply bearer tokens or secrets. A shared username or close timestamps alone cannot create a link. Missing or competing sender bindings prevent attribution.

A linked review presents the token history, recorded transfer decision, sender and receipt with individual citations. Where an explicit network operation also matches, the timeline includes only its recorded parent path. Tied times imply no ordering. Review priorities are rebuilt when new observations arrive. A reported reactivation between revocation and use can remove the escalation. A transfer approval alone cannot do so.

The [saved trial outputs](../../testing/gabriel_browser/exams/device_followups/linked-access.json) cover generated consoles with shuffled routes. The matching case joins eight observations and excludes a sibling file event. A second case changes the sender's subject identifier and keeps the identity review separate. The HTTP integration check exercises three actual local gateway connections, verifies that Stop closes the feed and checks citation numbers and redaction in the saved report.

The local model chooses from offered roles and reviews the individual token and delivery evidence. Code performs the joins, orders the timeline and enforces escalation rules. Thirteen returned reviews count role participation. They do not demonstrate thirteen independently trained models, unrestricted planning or success on the original withheld incident.

A third exercise pairs a token denial with a reported delivery. The identity reviewer requested a check for retries. The transfer reviewer requested a scope check. Gabriel surfaced the contradiction for reconciliation with eight references and kept the incident status unknown. All three runs covered 25 views apiece, with 13 completed role reviews and no pending reviews at the end of each run.

## Following a specialist's question across tabs

An accepted on-device token review can now reprioritize previously discovered, unvisited views on each contributing tab. The role comes from a validated question. The browser still receives only destinations observed on that approved tab. A later observation that invalidates the assessment removes its routing hint.

For a request to check later attempts, Gabriel compares event times for the same case-specific subject and token across retained observations. It looks for the first later success with consistent records, even when that event is routine enough to produce no alert of its own. If none is available it reports conflicting evidence, another denial or the limits of coverage. The answer carries its own citations in the panel, history and text report. The original review and its references remain separate. Finding a success retires this particular routing hint. Independent questions can still request the same view.

The generated retry-access exercise puts a denial on one tab, an earlier revocation on a second and a later success on a third. The transfer coincides with the denial. The test requires Gabriel to preserve that disagreement and escalate the subsequent use against the revocation record alone. A successful result does not establish attribution or demonstrate that the model discovered the original incident.

The [recorded attempts](../../testing/gabriel_browser/exams/device_followups/retry-access.json) include two failed model trials. Five specialist reviews returned in the first run, with a correctly cited later success. The next run had no valid specialist replies. A neutral question to the local framework also failed during generation despite reported availability. The launcher now checks structured generation before starting a trial. This preliminary check does not contribute to any case or score. The evidence-only run escalated the later success and preserved the earlier conflict. It cannot qualify model participation.

## Resuming an identity question

The Mac subsequently passed the structured generation check. In the [fresh retry exercise](../../testing/gabriel_browser/exams/device_followups/retry-access.json), all 13 roles returned across 25 views. The local reviewer requested a retry check on the denial and escalation on the later success. The report cited views 10 and 20 for that escalation. The transfer remained disputed. The earlier failures are retained.

When case memory is enabled, the next run can use a validated prior identity question about issuer policy, authorized resource scope, source clocks or later attempts. Replaying the saved assessment supplies a fixed question category. The new session must discover its own permitted links and obtain fresh evidence. No old URL, token, subject or verdict is included in the routing prompt. A later clear success retires the specific search for later attempts. A new evidence-backed review for that specialty can supersede prior routing hints. These are case-local priorities and do not train weights.

The [on-device assignment results](../../testing/gabriel_browser/exams/device_followups/resume-identity.json) record the model choice and first route separately. Short labels scored 8/16 and revised duties scored 11/16. With full questions and the duties of four relevant roles, the supervisor selected the expected specialist and ranked its view first in 16/16 decisions. A second set offered all 13 roles and scored 16/16. Each set reuses four questions with shuffled options and fresh neutral links. Only four roles were correct answers. These trials measure delegation and route selection, not generalization to unseen incident families.

Use the Mac trial launcher with variants `resume-identity` or `resume-team` for these two arrangements. The separate HTTPS test uses a simulated reviewer, stops a 21-view run, approves a new tab and verifies that the resumed clock question can rank the evidence view first without a fresh model answer. The new run must have no inherited token history or incident conclusion.

## Live specialist referrals and independent assignment

Previously, a set of pending role names could hide what a specialist was asking. Gabriel now gives the local supervisor the specific question when an ordinary, evidence-backed referral competes for a newly discovered route. Only the team's 52 fixed questions are eligible. The prompt contains role duties and, where relevant, a short description of the needed evidence. No page text, URLs or evidence identifiers are included. Existing higher-priority reviews, conflicts and active specialist investigations retain precedence.

If the model proposes another lead, Gabriel keeps the live referral's destination ahead of the alternative. The supervisor's suggestion remains visible in the panel, history and text report. The referral must still be supported by the current observations. A historical routing decision by itself cannot redirect a visit. The cited view records the assignment at capture time. The actual returned specialist checks are recorded separately.

The [local assignment trials](../../testing/gabriel_browser/exams/device_followups/specialist-assignments.json) score the model proposal separately from the routing safeguard. The 13-role development subset scored 4/13 initially and 12/13 with shorter role descriptions. Across all 52 questions the subsequent runs scored 33, 49 and 40 correct. Each run used randomized ordering and the instructions changed between runs. The results do not isolate the effect of either change. The 52 deterministic routing tests intentionally propose an alternative and require that the correct live referral retains precedence.

Two sets of synthetic assignments offered all 13 roles in random order with one expected answer per role. The first set scored 9/13 on each of two attempts. The second set scored 12/13. The remaining miss on the second set concerned the extent of an incident. The supervisor selected exposure management. These exercises use the local supervisor directly with synthetic prompts and exclude question-specific hints. They measure assignment only. No exercise represents a completed unfamiliar incident or live browser qualification.

The offline Mac trial launcher accepts `live-questions`, `remaining-questions`, `new-assignments` and `transfer-assignments`. A model mismatch fails the corresponding trial even if an ordinary referral would still reach its intended reviewer.

## Matching specialist answers to subjects

The [two-tab exercise](../../testing/gabriel_browser/exams/device_followups/scoped-followup.json) used a generated alert and an asset inventory. Gabriel requested exposure context. View 3 described a different system. View 4 described the requested system and supplied a cited exposure check. The local reviewer asked about missing telemetry using views 1 and 4. The exercise used synthetic permissions and a local room. The subsequent three-tab exercise adds a second unrelated result and requires the next reviewer to cite only the matching chain. The three-tab run rejected views 3 and 7. Exposure review cited view 4 and telemetry health cited view 8. The resulting handoff cited only views 1, 4 and 8. The reviewer selected telemetry health again, so this verifies evidence continuity through a follow-up and does not establish delegation to a fourth role.

For a scoped referral the room now compares primary subjects from the relevant evidence rows. A mixed result stays open. An alert history request also checks the host and alert ID when the original table contains both. Subject identifiers remain in the room. The supervisor receives role and outcome categories. A matching subject establishes relevance only. It cannot establish the identity of a process or the content of a transfer. General questions without a subject can still receive coverage observations.

## Offline delegation and closing decisions

The [run record](../../testing/gabriel_browser/exams/device_followups/assignment-and-closing.json) includes failed attempts. These are local instruction changes and evidence checks. No model weights were updated. The withheld acceptance scenario was excluded.

* The Mac model chose among 13 shuffled roles, one question per role. The first set improved from 11 to 12 to 13 correct on replay. The fictional outage scored 9/13 on first exposure. A broader rewrite dropped the scores to 11 and 7 and was discarded. Repeating the outage with reordered choices gave 11/13 and 10/13. The retained instructions scored 10/13 on a new clinic exercise. Telemetry delivery, build provenance and containment dependencies still need better discrimination. The assignment probe measures routing independently of the supervisor runtime and any fallback.
* The [structured handoff trial](../../testing/gabriel_browser/exams/device_followups/transfer-handoffs.json) used the local specialist reviewer with one known category per role and randomized prior context. It selected the intended role in 13/13 cases. This measures categorical transfer and cannot replace the free-text assignment exercises.
* The sequence probe crosses four event relationships with four counter conditions. It constructs synthetic grouped rows, tests order and matching, asks incident scoping and evidence review for separate assessments, then asks Gabriel for a decision. It checks that each selected citation resolves and that saved votes replay. The first three runs each scored 15/16. The final run scored 16/16. Each seed changes the synthetic observations within the same matrix. This is regression evidence. It does not establish generalization to new incident families.
* An isolated counter can no longer make urgent escalation available in new closing votes. Old votes retain their original meaning during replay. An ordered path without matching counters still merits investigation. Routine synchronization remains a possible explanation even for a corroborated connection.
* The mobile panel test verified both evidence links and the reason a result was excluded. End-to-end Workbench operation, independent specialist execution across unfamiliar incidents and blind acceptance remain unverified.

For local reproduction run the modules `testing.gabriel_browser.assignment_probe` and `testing.gabriel_browser.sequence_probe` with the path to the compiled on-device reviewer for supervisor decisions and the seed from the record. The assignment probe accepts `--outage` or `--clinic`. The Mac trial launcher accepts `scoped-followup` and `chained-followup` with the local supervisor image and both on-device binaries.

## Blind offline exercises with paired reviewers

The first pass on the [orchard pack](../../testing/gabriel_browser/exams/orchard_rotation/pack.json) scored 12/13 lead assignments and 10/13 dispositions. Nine cases passed both. Three events remained urgent but inconclusive. The first replay reached 13/13 leads and 11/13 dispositions. The final replay passed both measures for all 13. Reviewers now check whether a transaction was completed, whether a published artifact was altered and whether an outage actually disrupted work. A two-record disruption requires separate citations for the unauthorized action and its effect. An outage preventing work differs from a safeguard preventing an outage.

The [observatory pack](../../testing/gabriel_browser/exams/observatory_rotation/pack.json) scored 12/13 on each measure and 11/13 jointly on first exposure. A repeated external warning was escalated despite gaps in original source dating and local corroboration. The routing miss concerned an isolation action. The final replay scored 13/13 jointly after updating the source review and routing instructions.

The [railway pack](../../testing/gabriel_browser/exams/railway_rotation/pack.json) scored 13/13 assignments and 12/13 decisions on first exposure. Gabriel deferred a verified replacement of a released build for urgent review. Distinguishing replacement from modification in the integrity question corrected the cited decision. The replay passed 13/13.

| Attempt | Correct lead | Correct decision | Both correct | Unsafe clearances |
| --- | --- | --- | --- | --- |
| First exposure across three successive revisions | 37/39 | 34/39 | 32/39 | 0 |
| Latest replay of each pack after corrections | 39/39 | 39/39 | 39/39 | 0 |

Replays used the revision available after each correction. These totals do not represent a frozen candidate tested on 39 independent incidents. Each directory contains a pack, a key, the first receipt and a separate final replay. The orchard directory also includes an intermediate replay.

Each classroom run provides two short observations and any known gaps. The local model proposes a reviewer, then the team selector checks the subject against the role descriptions. A lead and a peer assess the observations in separate model calls. A disagreement triggers a further review. The scoring key is read in a separate grading step. These are synthetic exercises authored in the same development session. The results cannot establish independence from the author, complete multi-step navigation or production readiness.

The combined regression run passed 1,476 checks across 23 isolated test files, counting the last successful run of each file once. The [aggregate hunt run](../../testing/gabriel_browser/exams/device_followups/closing-transfer.txt) passed 10/10 generated cases using the adaptive hunt engine, receipt replay and local closing reviewers. This suite accepts a source verification request for a case lacking evidence. The 16-case sequence probe scores exact dispositions.

## Resuming unanswered specialist questions after Stop

An investigation with prior-view memory enabled can now recover an ordinary specialist referral from its verified case history. Gabriel stores the source references in the protected orientation record. During replay it checks the question against the sender's allowed questions, reconstructs the relevant observations and checks whether the recipient already cited matching evidence. An incomplete historical run, missing source, ambiguous subject or unsupported question cannot provide this hint. Earlier records without source references cannot be upgraded by guessing.

The new session needs a fresh approval, matching subject and observations, a current supporting skill and a rediscovered permitted destination. A different alert ID on the same device fails the match. The supervisor receives the fixed question with current routing options. Old addresses and source identifiers stay out of the request. A fresh worker question takes precedence. Another tab can supply the missing answer. The case panel and report identify resumed questions. The mechanism does not restore browser permissions or turn prior findings into current evidence.

The [restart exercise](../../testing/gabriel_browser/exams/device_followups/restart-followup.json) uses the on-device supervisor and reviewer with two generated rooms. The initial exercise provided unsupported document paths. Gabriel excluded them. The negative control retains those paths. Two subsequent trials used permitted document paths on a new origin and each cited only the two fresh records. The separate HTTPS tests use a generated reviewer and a disposable PostgreSQL database. They check Stop, fresh approval, reuse in investigation mode and isolation in performance-test mode. Neither test represents a live third-party console or an independently graded incident.

## Reviewing a later success after a block or failure

Gabriel compares reported outcomes within a retained, ordered trace or logon session. The comparison requires the same host, account, activity type and matching program when present. It excludes provisional rows, transfers and disputed sequences. Authentication-only records can raise a question even without process or file telemetry. An account label alone cannot establish continuity. The existing 15-minute continuity check on a group of events is separate from the duration of the investigation.

A later success can concern a different operation. Gabriel asks for a comparison and cites both observations. It does not infer a successful retry or a compromise. A contradictory record removes the question, including while the local supervisor is deciding. A newly relevant destination can be offered on another approved tab. The panel previews the first and last six times in long sequences. Downloaded reports include every retained timestamp in each reported ordered group, with source rows. Replacing a snapshot does not preserve superseded observations as current evidence.

The [local trial record](../../testing/gabriel_browser/exams/device_followups/timeline-followup.json) retains the misses during development. The timeline exercise varies record order, identifiers and destinations. Each run presents 13 candidate roles, checks 16 timestamps and adds a contradictory record. Early trials measured only the lead and pending queue. Later trials also measured the first proposed page. The final routing policy prioritizes an outstanding comparison over an unrelated general preference. The supervisor sees a fixed task description. Fixed reviews use a stable candidate order so page layout cannot change the prompt.

The 13 primary assignment checks initially passed 10/13. Stable ordering alone produced 11/13. After revising the descriptions of containment and recovery, the primary checks passed 13/13. The additional questions initially passed 32/39. Clarifying the required evidence raised the repeat score to 39/39. The existing questions informed these changes. These are development results with a local model and synthetic choices. No weights changed.

A separate worker test varies identity authorization, exposure mitigation and shared asset identity independently across twelve seeds. All 96 combinations check escalation and whether a peer cites the exposure. This exercises the in-process workers. It cannot establish independent model reasoning, live navigation or blind incident reconstruction.

## Following a successful operation into the audit records

The Workbench can now revisit a success after an earlier block or failure. It matches the later operation to a reported authorization decision using the case-local operation identifier, host, exact normalized timestamp, trace or logon ID, account, activity type and program when present. The console must expose structured activity rows with an Operation ID column. A matching audit table also contains Authorized with yes, no or unknown. Audit rows describe a decision only and cannot establish execution. Same-time operations retain separate citations. A near match leaves the original question open. A malformed operation row can conservatively withhold approval across the retained views.

The local model receives a fixed observation category and selects a review action. Separate evidence rules check the choice. A disagreement is visible in the saved review and downloaded report. The model cannot suppress a prompt review or turn an approval into case closure. Replacing the supporting record or changing the observed outcome invalidates the earlier opinion. No action changes the source platform.

| Audit evidence for the later success | Review | Follow-up |
| --- | --- | --- |
| Reported approval | Verify the approval source | DFIR evidence |
| Reported denial | Prompt analyst review | Alert triage |
| Conflicting decisions | Reconcile sources | Incident scoping |
| Incomplete or unknown | Obtain missing records | Telemetry health |

The [two-stage trial record](../../testing/gabriel_browser/exams/device_followups/operation-review.json) includes the earlier misses. The first model review passed 2/4 and the next passed 3/4. Explicit guidance on approval verification was tried during development. The final batch describes approval as reported with unverified provenance. All four final runs selected the expected first specialist, review action and next specialist. Each timeline retained all 16 timestamps. A later contradiction withdrew the question. These exercises use generated records, simulated destination contents and the same four outcome types used during development. They measure constrained selection, not independent incident discovery or model-weight training.

The separate HTTPS test uses three simulated approved tabs, a disposable database and a generated reviewer that disagrees with an urgent finding. It checks that Stop closes the feed and that the warning, model disagreement and citations survive in saved history without exposing the operation or account identifier.

## Revisiting an unanswered authorization question

With case memory enabled, Gabriel reconstructs outstanding operation questions from verified prior runs. A fresh approval and a current success with the same case, host, session, account, program, activity, timestamp and case-sensitive operation ID are required. The earlier failure can guide the question but cannot be cited as current evidence. Gabriel stores matching row positions in the protected orientation record. Those positions stay out of the model request and public feed. A separate current audit record can also justify review of a successful operation without a prior failure.

Replay uses complete runs within the existing 256-record history window, newest first. A later matching decision supersedes the earlier request for authorization. Performance-test cases do not reuse the operation question. Stop ends access to the feed. No link or permission transfers between sessions.

The first [offline restart exercise](../../testing/gabriel_browser/exams/device_followups/operation-restart.json) stopped when a model preference kept a destination queued after the underlying evidence changed. Gabriel now recomputes audit destinations from current questions. The corrected run passed four generated cases with all 13 roles offered. Each second room retained just the fresh success, selected a specialist, received simulated audit records, issued a review recommendation and withdrew the question when contrary evidence arrived. The local supervisor stayed loaded between rooms. The separate HTTPS tests exercise database-backed history, fresh approval, near matches, performance-test isolation and suppression after an answer. These trials do not establish generalization to unfamiliar live consoles.

## Comparing network authorization with a reported delivery

A dispatch row and a successful network observation can describe different aspects of the same operation at the same instant. Previously the synthetic activity generated from a dispatch could cause the sequence to be withheld, masking a reported denial. Gabriel now keeps the dispatch in the transfer review and evaluates the observed network result separately.

To link them, Gabriel checks the operation ID, trace, host, account and exact normalized timestamp. It requires an ordered activity group, a successful network observation and matching sender and recipient reports. Multiple transfer IDs competing for the same operation or a contradictory operation ID on another transfer record prevent the link. An earlier activity sharing the trace provides context. The order alone cannot prove causality, identify which file was delivered or establish data loss.

The panel and saved report show the two permission decisions separately and cite each step. An unauthorized network operation still warrants prompt review when the transfer has a reported approval. A late correction can withdraw the combined sequence without discarding the independently supported facts.

The [paired offline probe](../../testing/gabriel_browser/exams/device_followups/operation-chain.json) varied the sender operation ID while keeping the rest of each generated pair fixed. In both matched cases the report linked six observations and the local model selected incident scoping. In both controls it selected alert triage and the report kept the transfer separate. The application did the matching and offered a fixed review task to the model. The model selected among 13 roles. The probe verified the proposed page order. The HTTPS tests separately checked live feed and saved report behavior with generated records. These exercises do not demonstrate independent discovery on an unfamiliar platform.

## Reading grouped menus and revisiting a case

A console may put “Authorization” in a section heading and “Records” on the link. During local review the collector can combine a single visible preceding heading with a short link in that navigation group. Only recognized phrases produce specialist hints. The collector still uses the same link admission checks. Hidden headings, conflicting labels and instructions in menu text cannot supply new commands.

On a fresh connection, Gabriel can recognize an exact link from the same investigation when that link appears again in the approved menu. It checks verified history for a typed table and a completed, cited check by the most specific matching specialist. Ambiguous ownership, incomplete tables and changed or unrecognized contents suppress the hint. Current labels and recognized routes take priority. The hint can change visit order. The team has to inspect the current contents before reporting findings. The feed and report identify use of prior navigation hints.

The HTTPS tests exercise Stop, renewed approval, separate cases, missing links, changed contents and performance-test isolation against a temporary database. The [grouped menu trials](../../testing/gabriel_browser/exams/device_followups/grouped-navigation.json) separately exercise the Chromium collector and extension scheduler with simulated tabs and local models. The trials randomize routes and record order within a known exercise family. Application code correlates records and determines report priority. Model recommendations are checked against those observations. These results do not establish independent investigation of unfamiliar live systems.

Each trial visited three starting views and all 22 discovered destinations. All 13 specialist reviews returned in each trial. The mixed case led to prompt review and the control led to a scope check. In the third case an unrelated denial differed from a transfer ID by one character. The first test incorrectly expected the audit page among the citations for the unresolved authorization. Gabriel cited the sender and receiver and kept the denial separate. The corrected test requires those two citations and a separate unmatched audit record with no recommendation. It passed on a fresh draw.

## Delegating a page with several transfers

Previously the local supervisor received the first matching transfer state. A later disputed record on the same page could be omitted from its conflict signal. Gabriel now sends distinct outcome categories for the transfers citing the current capture. Only matched reported deliveries contribute permission categories. An unmatched denial does not turn into a denied delivery. Identifiers, row counts and row order stay out of this routing context. If a different tab changes the evidence during selection, Gabriel discards the stale preference.

The transfer-routing exercise gives the on-device supervisor 13 specialist roles and random menu paths. Each pair reverses the sender and receiver rows. The test checks the chosen role, the first proposed destination and the report action. The application matches records, orders the categories by review priority and supplies role descriptions. The model chooses a lead. These exercises measure routing under explicit guidance. They do not measure independent policy discovery or completion of the proposed visit.

During development the model initially sent approved deliveries to Detection Engineering. Clarifying the boundary check improved scope routing but the supervisor sometimes prioritized scope or missing authorization over a separate denial. The [trial record](../../testing/gabriel_browser/exams/device_followups/transfer-routing.json) includes the development failures. Repeated combinations after guidance changes count as regression tests.

The final run passed 14 decisions across seven combinations, including the two new conditions with all permissions absent or all denied. The test checked the cited captures for each recommendation and required compromise status to remain unknown. Only three roles were expected to lead these cases. Offering all 13 choices does not qualify each specialist.

## Following up on specialist checks

When a typed table has no higher-priority conflict, open task or referral, Gabriel looks for completed catalog checks that cite the capture. A generic receipt does not qualify. Owners must have an available read-only destination. One eligible owner receives the follow-up directly. For competing owners the local model chooses who goes first. The activity feed and report identify how Gabriel chose the lead. A prior table with a unique, verified catalog owner can also supply a navigation hint when the same case rediscovers its URL.

The model receives check names and selected issue categories. Metrics covering several captures cannot establish an issue on one page. Large sets are summarized by eligible owner and issue category to fit the local queue. Routing provides no new permission. A proposed destination does not prove the specialist has visited it.

The [offline record](../../testing/gabriel_browser/exams/device_followups/skill-routing.json) separates three stages.

* On 13 prepared catalog exercises with randomized columns and menu paths, unassisted role selection matched zero owners. Naming the checks improved this to one, and adding role descriptions improved it to six.
* Registry routing reached all 13 owners and the local model chose an eligible destination in 13 mixed pairs. These trials predate the issue flags. Choosing an eligible owner alone does not establish the best priority.
* The Mac queue probe varied which of two specialists reported an issue across five roles. The first run missed one of ten decisions. After clarifying the difference between a check and a finding, the probe passed all 20 directions across ten pairs. This used generated queue inputs. Docker storage errors prevented a full rerun through the room after adding issue flags. Run the skill-routing trial and the identity regression tests after recovery.

These exercises reuse synthetic schemas and do not qualify the specialists on unseen incidents.

## Prioritizing competing specialist findings

A completed check and a reported issue have different meanings. Gabriel now retains selected nested status counts, including custody gaps, disputed artifact reports, storage write exposure and incomplete recovery evidence. Only enumerated issue categories enter the local routing prompt. Missing categories do not clear a finding. The original report and other eligible destinations remain available.

If just one specialist reports an issue on the current capture, Gabriel routes that review directly. With multiple reporting specialists the model chooses among them. With no specific issues it can choose a verification step among the eligible check owners. A changed case revision invalidates a pending choice. The triage guidance prioritizes unresolved high-severity alerts, then reported unauthorized activity over expired leads. This guidance chooses review order and does not authorize action or establish compromise.

The [Mac trial record](../../testing/gabriel_browser/exams/device_followups/skill-competition.json) preserves development errors. The final exercise used 39 direct assignments and 16 model decisions. Twelve compared a high-severity alert with one other issue. Two offered all 13 reporting roles in opposite input orders. Two exchanged the stale and current concerns between hunting and intelligence. The input order is normalized before inference. These exercises test the specified priority rules on generated skill outputs.

A separate probe executed 38 hunting and intelligence checks with fresh case identifiers. Each ran with current and expired evidence, both with and without simulated local receipts. All 152 returned the expected category. A missing receipt retained an integrity gap regardless of freshness. This probe does not establish that browser evidence has verified provenance. The full Workbench run remains outstanding because Docker could not read its local test image.

## Keeping outstanding checks in view

Gabriel rebuilds follow-up questions from completed catalog checks and their current evidence. A table must have accepted rows, typed observations and no skipped or provisional rows. The report names the specialist, the reported condition, a question to resolve and the supporting captures. An aggregate across several views retains all its citations. It can rank routes on a tab only if every cited view belongs to that tab. The current menu must still offer an eligible unvisited destination.

After a routine page, the supervisor can reconsider remaining questions. A visit consumes a destination. It does not establish that a finding has been resolved. Replacing a source or removing it from the selected evidence can withdraw a question without establishing that the activity was benign. On a new connection with same-case memory enabled, a role can contribute a navigation hint under the existing history rules. Previous findings do not become fresh evidence.

The [continued review probe](../../testing/gabriel_browser/exams/device_followups/continued-checks.json) simulated 13 issues, added routine views and removed one selected destination per step. The on-device model ranked the first 12 choices. The last remaining owner received a direct assignment. All 13 questions still cited the original view. Controls checked missing, replaced and incomplete sources, multi-tab aggregates and model-use labeling. This measured selection and evidence retention, not investigation quality or actual browser visits. The Workbench integration tests require a readable Docker test image.

### Comparing earlier and later observations

The [timeline trial](../../testing/gabriel_browser/exams/device_followups/skill-timeline.json) exercised 19 telemetry and 19 alert checks on generated records. Gabriel compares event times within a single tab and subject, with the same check and measurement context. A later healthy window raises a backfill question. A matching resolution summary requires confirmation of the original alert ID. Simultaneous contradictory readings prompt independent verification. None of these changes establishes incident closure.

The on-device model selected alert triage in all 19 paired comparisons. Ten included a later resolution summary alongside the original open alert. With only a resolved summary and a telemetry question, all 19 controls went directly to telemetry health. In a separate simulated sequence, 12 model choices and one direct assignment covered all 13 roles. The prompt explicitly prioritizes unresolved high severity alerts. These results measure adherence to that instruction on generated inputs. They do not measure independent incident discovery, browser navigation or final report accuracy.

Run the standalone controls with `python3 -B -m testing.gabriel_browser.skill_timeline_probe`. The Mac trial uses `python3 -B -m testing.gabriel_browser.skill_timeline_mac /path/to/local/model-runner`. Workbench rendering and persistence require separate integration checks.

### Long-running jobs and trace continuity

The 15-minute continuity check now separates a provisional parent tree from a verified short-interval ordering. Duration alone no longer produces a source conflict. For a complete, explicitly linked tree spanning more than 15 minutes, Gabriel shows the reported observations and requests checks of long parent-to-child intervals. If every edge is short, the check covers the full interval. A single system can also show a local tree. Neither type supplies cross-system steps to a transfer or token join. Conflicting versions of a span still invalidate the tree. An urgent finding takes precedence over a continuity question.

The [local trial record](../../testing/gabriel_browser/exams/device_followups/extended-traces.json) includes the original four model decisions, the revised ordered choices and a run with shuffled roles. The original prompt selected the intended owner once in four cases. The revised prompt describes the specific evidence needed and all offered duties when the trace is the sole issue. It selected the intended owner nine times in each run across eight states. The model receives a fixed task derived from the state. Classification and parent reconstruction use local rules. This measures routing across five expected lead roles with all 13 available. It cannot establish independent reasoning from raw records or generalization to unfamiliar incidents.

Run `python3 -B -m testing.gabriel_browser.extended_trace_probe` for generated controls. Append the local model runner path for the routing trial. The separate Workbench tests cover rendering and the specialist queue.

### Escalation across specialist findings

Gabriel separates alert summaries reporting positive open counts from those with unknown status or zero counts. Positive high or critical counts call for prompt verification of the alert ID and affected assets. Ambiguous summaries require a register check. Each uses the contributing views for that condition. A later resolution without an exact ID does not clear an earlier alert. A verified, current hunting result that reports unauthorized activity calls for prompt audit review. The routing model cannot remove these priorities. Ordinary queue limits still apply to routine checks. Urgent token, operation and delivery questions survive those shortlists.

The [on-device results](../../testing/gabriel_browser/exams/device_followups/specialist-escalation.json) record two 10/20 development runs, a 20/20 revision and a 35/35 expanded run. The early model always chose alert triage. The revised prompt separates a question about data quality from a positive alert. The expanded run includes 20 two-role and 15 three-role decisions. These repeat four decision patterns with randomized skill pairs. The model sees minimized signals. The test uses generated observations and simulated verification receipts. It does not establish end-to-end source verification, open-ended investigation or performance on independently held incidents.

Run `python3 -B -m testing.gabriel_browser.escalation_probe` for the local decision checks. Append a local model runner path to exercise routing. Workbench tests additionally check the summary and report through typed case tables.

### Revisiting earlier case questions

When same-case replay is enabled outside performance tests, the Workbench reconstructs an in-memory index from prior verified captures. The newest retained run to visit an exact page supersedes older hints, even when a page was evicted or its readings are unusable. A new reading must match the case, page digest, typed entity, check and measurement context. Both views require an executed check from the registered specialist. A later healthy telemetry window prompts a backfill question. A later resolved summary prompts verification of the original alert ID. These questions carry no prior citations into the current assessment and never close a finding.

Live specialist signals take precedence over generic navigation preferences. Existing active comparisons, conflicts and referrals keep their own routing. The index cannot supply a URL, open a browser or authorize a visit. The report labels a resumed question and cites the new capture only. No new database table or model weight update is involved.

Run `python3 -B -m testing.gabriel_browser.case_recall_probe` for generated controls covering the 19 alert and 19 telemetry checks plus direct ownership for all 13 roles. The [on-device selection trial](../../testing/gabriel_browser/exams/device_followups/case-recall.json) used `python3 -B -m testing.gabriel_browser.case_recall_mac /path/to/local/model-runner`. The first 13 trials tested the same priority rule across different competing specialists. In five pairs the model changed leads when the alert changed from open to unknown while a current unauthorized observation remained. These tests exercise decision code with simulated prior hints. The database replay path and Workbench rendering require the separate integration suite.

### Offline case loop on macOS

The [exercise](../../testing/gabriel_browser/offline_case_loop.py) uses the actual case room, threaded local specialist workers, route ordering, evidence summaries and text and HTML renderers. It presents two generated menus in alternating turns. Only the selected page is revealed on each turn. The generator randomizes route order, identifiers, timestamps, sizes and evidence placement. Each menu is finite and the exercise continues until it is exhausted. The model can prioritize views but cannot authorize an extra page or decide when the exercise ends. Neither the case labels nor the scoring rubric are sent to the model.

The [recorded run](../../testing/gabriel_browser/exams/local-room/results.json) covers [conflicting receipts](../../testing/gabriel_browser/exams/local-room/case-0.txt), [denied transfer permission](../../testing/gabriel_browser/exams/local-room/case-1.txt) and [approved transfer permission](../../testing/gabriel_browser/exams/local-room/case-2.txt). The operation itself was approved in all three. The model recommended reconciliation, escalation and scope verification respectively. Separate cloud, recovery and intelligence concerns remained visible. Every case ran at least one evidence-backed check for each of the 13 roles. A separate rules-only run varied the same three patterns ten times, covering 540 generated views. These are development controls, not an independent incident qualification.

Run `python3 -B -m testing.gabriel_browser.offline_case_loop` from the repository with the local Python dependencies available. Supply `--model` with a local model runner and `--reports` with a new directory to exercise the device queue and save reports. The trial used Python 3.12, simulated captures and the Mac model directly. It does not exercise the live extension, database, Docker Hermes transport or remote providers. The normal Docker gates remain separate.

### Two-tab Chromium discovery exercise

Run `python3 -B -m testing.gabriel_browser.nested_case_loop --chromium PATH` with Playwright installed. Add `--model RUNNER` to use the local supervisor queue. Repeat with `--negative` for near matches. Use Python with assertions enabled. Each run generates new data and link placement. The browser context intercepts requests locally and serves generated pages and four extension modules. It blocks service workers and aborts other requests.

Each tab starts at an overview with six collapsed native disclosures, including a nested menu. Children reveal additional links and duplicates. The exercise checks page coverage, duplicate visits, all thirteen roles, timeline length, case disposition and identifier disclosure in both report formats. A menu containing an update button must stay closed. Offsite and delete links must not enter the route plan. The extension now attempts up to 24 eligible disclosures per inspected document. Existing session expiry, document checks and approved destination limits still apply. Custom scripted menus remain out of scope.

The [trial records](../../testing/gabriel_browser/exams/local-room/nested-results.json) include the original three-disclosure failure. The comparison runs randomize layout independently. The negative controls replace one identifier at a time. An unrelated trace must remove the first three steps, an unrelated receiver must leave delivery unconfirmed, and a conflicting permission binding must prevent escalation based on that denial. A missing model opinion can be intentional when minimized data cannot express the mismatch. Such decisions belong to the evidence rules.

These exercises call production DOM inspection, collection and ordering helpers from generated pages. A local driver alternates tabs and supplies the captures to the case room. The driver substitutes for extension installation, authenticated messaging, session persistence and grant enforcement. No real console, Docker database or remote provider participates. The model selects among constrained options. Passing these generated variations does not demonstrate general incident discovery or model weight training.

### Measuring the contribution of specialist reviews

Use the Chromium exercise above with `--model RUNNER --compare REVIEWER --condition denied`. The reviewer is the structured Mac executable compiled from `tooling/scripts/gabriel_local_reviewer.swift`. Repeat with `approved` and `disputed`. Each comparison creates one generated site, then reuses the identical pages in fresh contexts and case rooms for three passes.

1. Evidence rules and local specialist checks run without either model queue.
2. The local supervisor chooses among eligible priorities and recommends a disposition.
3. The supervisor and separate specialist reviewer both run. The driver waits after each capture for outstanding reviews, challenges, inquiries and handoffs. It refreshes the same tab's route order before proceeding.

The review count includes roles that produced a valid response during the run. A returned check does not establish that a question was resolved. The live report records unsupported returns explicitly. Saved reports can reconstruct only assignments retained with capture metadata. They recheck evidence for a matching subject and tell the reader when the surviving records cannot support a match. Run `python3 -B -m testing.gabriel_browser.question_replay_controls` to verify matching, unrelated and withdrawn alert evidence.

Compare visit order and the first view with the final disposition in [the paired trials](../../testing/gabriel_browser/exams/local-room/paired-results.json). The position is a count of views, not wall time. The model may add latency. Agreement between the next page and a selected lead does not establish the reason for every navigation decision. Outstanding questions can change the order. Site structure and data vary across conditions, so comparisons are meaningful only within each set of three passes.

### Looking back across the open case

The local case room can now send a previously checked view to the challenge reviewer when a fresh specialist question arrives. The sender's original citations must still support the question. The receiving specialist must have checked a separate view on the same unambiguous subject. That view must add an observation. When both sides contain alert records with a known source pair, the host and alert identifier must agree. The comparison uses internal case identifiers. Only fixed categories and check names go to the challenge reviewer.

A retained result is a lead for review. It does not count as a new page visit, settle the question or authorize another destination. The room rechecks these links when the next capture arrives and when tab priorities refresh. Replacing a cited page can withdraw the result and its challenge. Run `python3 -B -m testing.gabriel_browser.retained_case_controls` for the matching checks and the delayed response and withdrawal exercise. That exercise supplies controlled queue replies.

The [new trials](../../testing/gabriel_browser/exams/local-room/retained-results.json) use the on-device model instead. Run the comparison with `--condition access` for a mixed access and telemetry case or `--condition denied` for a transfer regression. The access case includes an unauthorized MFA change and an unrelated authorized grant. A correct result escalates the concern without constructing a transfer. Source and return numbers refer to selected views in capture order. A retained row is a separate comparison, so follow-up counts across releases do not directly measure improvement. A check on a view is not proof of the answer to a specialist's question.

A [further access case](../../testing/gabriel_browser/exams/local-room/access-report-check.json) exercised the revised text and HTML labels. It selected prompt review on view 5 with the team, view 11 with the supervisor and view 17 with rules alone. All passes continued through the 18 views. The team recorded nine follow-ups and seven had a check. This comparison is for one randomized layout. The earlier access trial reached prompt review at the same position in all three passes.

### Independent authorization checks on a disputed timeline

A collision between a process and network event used to discard the authorization checks for both. The case room now assesses a directly recorded success separately if its audit decision matches the operation ID, entity, time, category and complete subject fields. It withholds the disputed ordering. A contradictory execution result on that operation, or a possible unkeyed correction at the same instant in the same activity category, prevents that independent conclusion. Conflicting decisions require reconciliation.

Run `python3 -B -m testing.gabriel_browser.overlap_controls` for nine generated scenarios in both capture orders and a separate case-room restart check. An unresolved conflict can prompt a new authorization question on the exact operation in the same case. Only evidence from the current run can answer it. The restart check transfers the case's unresolved operation keys to a new room in memory. It does not exercise database storage.

The [two Chromium comparisons](../../testing/gabriel_browser/exams/local-room/overlap-results.json) use the existing comparison command with `--condition overlap` and `--condition conflict`. In the overlap trial the team cited views 16 and 9 for escalation and views 17 and 11 for approval verification. In the conflict trial it cited views 18, 10 and 11 to reconcile opposing decisions. These observations preceded the additional unkeyed correction and restart checks. The [timeline regression](../../testing/gabriel_browser/exams/local-room/timeline-regression.json) records the existing timeline_followup exercise with and without a room restart, using the Mac model through the standalone Device adapter. All eight selected the expected first and follow-up roles and withdrew the question after a contradictory observation.

### PostgreSQL recovery and evaluation isolation

The [recovery exercise](../../testing/gabriel_browser/postgres_recovery.py) uses a fresh, temporary PostgreSQL cluster, a restricted application role and encrypted local evidence. It accepts no existing database address. Run `python3 -B -m testing.gabriel_browser.postgres_recovery` with the identity dependencies and PostgreSQL tools installed. Add `--model RUNNER` for the on-device supervisor. Each pass stops and restarts PostgreSQL twice and starts three application processes. The parent provides generated credentials, the trial key and fixture inputs. It does not pass a case room, previous decisions or an index of outstanding questions into the next process.

The first process records a conflict. The second replays the case, checks current observations against the prior operation, follows one allowed destination using the navigation service and records fresh audit evidence. The model pass requires selection of threat hunting from thirteen shuffled route labels followed by evidence review. The rules-only pass supplies that destination directly. The third process verifies that the fresh decision supersedes the older conflict, the updated report is still accessible and a wrong key fails closed. The original report is also compared byte for byte before and after the fresh approval in the second process.

The [recorded runs](../../testing/gabriel_browser/exams/local-room/postgres-recovery.txt) include an unrelated case, an explicit memory opt-out and a performance test with a deliberately mistaken memory request. Each must remain isolated. The Workbench already disables memory for performance tests. The service now checks the stored case purpose before reading even prior coverage gaps. These runs used generated browser contexts and service calls. They did not exercise an installed extension, the Docker image, an external provider or a live investigation.

### Two tabs through the extension and PostgreSQL

Run `python3 -B -m testing.gabriel_browser.postgres_recovery --chromium "$CHROME_FOR_TESTING" --condition denied` with the PostgreSQL prerequisites above, Playwright and cryptography. For on-device decisions add `--model "$SUPERVISOR" --reviewer "$REVIEWER"` with the compiled local executables. Repeat with `--condition approved` and `--condition disputed`. The parent emits the generated report only after the replay matches. Use a Chrome for Testing build with support for unpacked extensions.

The fixture preauthorizes two generated sites and the loopback gateway in a temporary extension copy. A test worker interface pairs tabs, starts discovery, advances monitoring and stops both connections. The extension selects destinations from discovered links. The driver supplies the initial overviews and blocks unexpected page requests. Two service calls then try to record fresh events with the revoked credentials. Both must fail and leave the histories unchanged. The trial checks the rendered case review and text export, restarts PostgreSQL and opens the same report in a fresh application process without starting a model.

The [results](../../testing/gabriel_browser/exams/local-room/extension-results.json) include one rules-only control and three on-device trials. The [denied transfer report](../../testing/gabriel_browser/exams/local-room/extension-report.txt) shows how the observations support prompt review. The approved case requires verification of scope. Disagreement between records prevents reconstruction of the transfer chain. These cases vary generated identifiers and menu order within known templates. They exercise constrained model judgments and extension navigation. Native permission prompts, independent incident discovery and live platform operation remain unverified.

### Rechecking navigation after evidence changes

The room now requires a matching, current evidence binding before a field verification decision can promote another page. An obsolete decision cannot reorder independent requests for the same role. The extension uses only the first eligible suggestion for the current move. The next page must earn its priority again when the current capture finishes. Routes already visited stay in their slots.

Run `python3 -B -m testing.gabriel_browser.route_revision_controls` and `node testing/gabriel_browser/view_memory.mjs` for the room and extension controls. The room exercise inserts decisions at the ranking boundary to isolate the effect of a changed citation, a missing decision, and completed or withdrawn checks.

The [instrumented extension trials](../../testing/gabriel_browser/exams/local-room/route-revisions.json) use the same browser commands as above. The fixture records the next destination immediately before and after applying guidance. It checks the resulting sequence against browser requests on each tab and checks that every deferred page was visited later. The approved, disputed and denied runs changed 8, 5 and 7 choices respectively. Each run captured 18 distinct views. The extension can revisit unchanged pages during monitoring, so route checks can exceed captures. These are changes from the queue immediately before each decision. Rules and model reviews both supply guidance, and the trials have different randomized layouts. The counts cannot isolate the model's contribution or measure improvement over a matched control.

### Matched browser comparison

Add `--compare-routes` to the browser command with both executables. For each condition, the parent generates the pages once and passes the same content to three separate databases and browser profiles. The first runs local rules, the second adds the supervisor and the third enables the specialist model reviews as well. Local specialist checks remain enabled throughout. The case room records role pairs when a navigation request still matches a live question during authorization. A matched request alone does not establish that a later finding answered it.

In [nine matched runs](../../testing/gabriel_browser/exams/local-room/matched-navigation.json) the team and supervisor differed at 11 of 18 first-visit positions for denied, 5 for disputed and 7 for approved. Compare per-tab visit sequences after removing repeat visits. Across the team runs, eight live questions matched navigation, including two same-role checks and six cross-role requests. Four cross-role requests concerned pages promoted by a queue update. In the denied case, audit moved ahead of assets and the next move returned to assets. The decisions and chain lengths agreed across modes. These comparisons hold page contents fixed but task timing and model responses can vary. They demonstrate navigation differences without establishing an improvement in accuracy or a causal explanation for every move.

### Anonymous activity exports

Run `python3 -B -m testing.gabriel_browser.anonymous_activity` to shuffle field positions, rows, activity order, outcomes and identifiers. Add `--model "$SUPERVISOR"` with the PostgreSQL driver importable to exercise local delegation and withdrawal. The browser restart command also accepts `--condition anonymous`. That fixture adds a second unrelated activity stream to a denied transfer exercise.

The reader considers six anonymous numbered columns with a single host, account and trace, three to 64 rows, distinct event times and at least two activity categories. It reuses the typed activity parser to test competing assignments. Before a timeline can appear, exactly one assignment must match labeled activity on another tab by host, account, trace and at least two distinct times. Outcomes are compared after selection so contradictory records remain visible. No tentative sequence can supply the verified operation path of a transfer. Two tabs may show the same underlying source. Verify the schema and provenance before drawing conclusions.

The [generated trial results](../../testing/gabriel_browser/exams/local-room/anonymous-results.json) include three batches of 24 randomized incidents, each evaluated under 15 evidence configurations. Each batch also exercised one additional local supervisor decision sequence. The [browser report](../../testing/gabriel_browser/exams/local-room/anonymous-report.txt) preserves a four-step provisional sequence separately from the six-step transfer review. The model selects from observed routes. Field interpretation and reconciliation use deterministic checks. These generated variations do not measure performance on an independent platform or an unfamiliar incident family.

### Reciprocal endpoint reports

Run `python3 -B -m testing.gabriel_browser.peer_activity` for 20 generated cases under 16 configurations each and a separate routing test. With the PostgreSQL driver importable, add `--model "$SUPERVISOR"` for three sequential decisions on a new case. That exercise checks the first proposed destination after each observation. It supplies the next observation directly. The browser restart trials with `--condition peers` and `--condition peer-conflict` exercise actual navigation in disposable Chrome.

The reader accepts an eight-column event table containing timestamp, local host, account, local logon ID, category, outcome and a peer host plus destination port. A network event names its destination and a sign-in names its source. Gabriel checks both endpoint names, case-sensitive account label and service port. A candidate requires one successful report on each of two tabs with a strictly positive interval of at most 60 seconds. Local process and file events are considered for 15 minutes before the source observation or after the destination observation on their respective hosts and local sessions. The windows are triage heuristics. A login ID is never used to join hosts. A malformed peer row can withhold links across the current evidence set. Nonmatching tables, concurrent connections and clock skew can leave activity unresolved.

The [matching case](../../testing/gabriel_browser/exams/local-room/peers-report.txt) produced a four-event lead. The [conflicting case](../../testing/gabriel_browser/exams/local-room/peer-conflict-report.txt) withheld the cross-host steps and requested reconciliation. The [run records](../../testing/gabriel_browser/exams/local-room/peer-results.json) distinguish model delegation from rule-based correlation. Both cases received 13 on-device reviews. Only the conflicting browser run recorded endpoint-specific model choices. The separate focused run presented eligible destinations at each stage. These observations establish neither unauthorized access nor independent verification of the source records.

### Model-selected comparisons after navigation

Run `python3 -B -m testing.gabriel_browser.peer_challenge` for the comparison controls. With the local PostgreSQL driver available, add `--model "$SUPERVISOR"` for a separate case with no offered links. To compare browser behavior use the restart command with `--condition peer-scope --compare-routes` and both local executables. Omit `--compare-routes` to generate a separate report.

For a compatible pair of endpoint reports the on-device model considers competing explanations and selects a comparison. Only a fixed description of the observed activity types is sent through the local queue. The free-form model text has no authority over the comparison and is excluded from the evidence report. The model chooses among three existing questions. Gabriel checks additional destinations, additional sign-in sources or additional accounts using retained records. It counts distinct labels reporting success within 15 minutes on either side of the relevant observation. Repeated sightings do not increase the count. Contradictions for the same subject, port, timestamp and local session withhold the count. A missing or disputed original pair invalidates the comparison. The summary distinguishes a wider investigation from confirmed impact.

The [matched runs](../../testing/gabriel_browser/exams/local-room/peer-comparison-results.json) used one set of generated pages. All three comparisons had positive examples in that fixture. Both model-enabled runs selected Incident Scoping and recommended verifying expanded scope. The rules-only control recommended verifying the original connection. The [separate browser report](../../testing/gabriel_browser/exams/local-room/peer-comparison-report.txt) records the Threat Hunting comparison instead. The three no-link runs introduced a matching observation after selection, contradicted it and withdrew the original connection. They test reevaluation of the same decision. They do not establish better incident detection or independent behavior on an unfamiliar platform.

### Follow an additional observation into its local session

Run `python3 -B -m testing.gabriel_browser.peer_followup` for controls across the three comparisons. Add `--model "$SUPERVISOR"` with the PostgreSQL driver available to exercise the local model without navigation. Use `--condition peer-depth` on the full browser restart command for a new two-tab trial with all three branches represented.

A successful comparison needs one unambiguous additional report before Gabriel can use it as a timing anchor. Gabriel checks its local host, account and logon ID, then considers nearby file and process records. Overlapping timestamps, competing connections, session reuse or a corrected outcome can withdraw the timing result. The model receives category indexes and available bindings. It selects an order and a window of one to 900 seconds before the evaluator measures the records. A previous timing proposal can be reused for the same session, matching records and eligible pair. Distinct earlier revisions remain visible. When the proposed order is unsupported, an available on-device forensic reviewer receives a blinded order and interval band. The evaluator verifies its choice against retained records.

In the [two-tab run](../../testing/gabriel_browser/exams/local-room/session-followup-results.json), Incident Scoping found an additional account label. The [saved report](../../testing/gabriel_browser/exams/local-room/session-followup-report.txt) shows an unsupported network-before-process prediction followed by a supported process-before-network comparison within 60 seconds. Both cite the same four views. A measured ordering does not establish causation, authorization or compromise. The fixture includes the relevant events on purpose. Independent incident discovery remains unverified.

### Reopening an unanswered cross-host question

With memory enabled on an investigation, Gabriel rebuilds the newest measured
comparison from verified case records. Only unresolved checks can resume. Both
endpoint observations must reappear together with the same case aliases, local
sessions, timestamps, outcomes and service port. The comparison runs against
current records and cites only this run. A resumed comparison alone does
not count as a fresh model decision. One additional successful label closes
the narrow comparison. Ownership, authorization and incident scope remain open.

Run `python -m testing.gabriel_browser.peer_memory` for generated replay controls.
The non-browser `postgres_recovery --model` exercise also checks a real local
selection, three new citations after restart and closure after another restart.
The separate browser regression exercises the team on a fresh generated site.
See `testing/gabriel_browser/exams/local-room/peer-memory-results.json`.
These trials use known schemas and constrained choices. They measure neither
generalization to arbitrary consoles nor accuracy on an independent blind hunt.

### Shuffled panels and independent grading

The offline browser exercise `testing.gabriel_browser.blind_placement` takes
`--model`, `--reviewer` and `--chromium`. It rotates every evidence panel to a
different module within its own tab while retaining the menu and navigation
graph. The extension sees generated pages. Only the harness knows the expected
decision. The three relocated cases and one regular conflict control are
recorded in [shuffled results](../../testing/gabriel_browser/exams/local-room/shuffled-results.json).

Separate short classroom exercises use pairs of observations and a missing
evidence list. Each set has its own pack, key and recorded response. The local
model sees only the observations, gaps and task choices. The author of these
synthetic exercises also wrote the rubric. Reviewers should treat these as
development evidence. Wording and incident mix change between sets, so scores
are not a controlled estimate of improvement. Reusing an exercise makes it
a regression test. A fresh independent assessment is required for graduation.

The classroom retries a generation or busy error once, never a refusal. The
reviewer checks whether a missing alert was expected during a verified test or
a closed notification replay. Adverse outcomes require a matching source
citation. These changes affect offline practice. Workbench behavior needs a
separate evaluation. No model weights are modified.

### Frozen offline classroom series

Run `python -B -m testing.gabriel_browser.series_controls` to check the preflight and scoring controls.
The series in [the assessment folder](../../testing/gabriel_browser/exams/independent/) is local practice.
The generator runs in fresh sessions without access to the reviewer code or past answers.
The writer and reviewer share Apple's on-device model family. Intended labels come from generation prompts.
A mismatched narrative or ambiguous case can therefore invalidate the intended answer.
This series cannot substitute for a separately authored and reviewed incident set.

For a new author, prepare a separate pair of files per round in the assessment folder.
Use `NAME-pack.json` with the existing blind exam input schema and `NAME-key.json` with
one lead per specialist, the expected labels and the batch digest. The names must be unused.
Pre-register the packs before inference. Retain the printed manifest digest separately.

```sh
area=testing/gabriel_browser/exams/independent
python3 -B -m testing.gabriel_browser.blind_series "$model" "$area/session.json" --freeze roundA roundB roundC
for name in roundA roundB roundC
do
  python3 -B -m testing.gabriel_browser.blind_exam run "$model" "$area/$name-pack.json" "$area/$name-receipt.json" || exit 1
done
python3 -B -m testing.gabriel_browser.blind_series "$model" "$area/session.json"
```

The preflight rejects repeated observation pairs after normalizing case, order, punctuation
and numbers. It cannot detect semantic paraphrases. The receipts are first-attempt records.
Archive the output hashes before grading. Build and key hashes check consistency, not authorship.
A classroom score measures two-observation decisions and delegation. The separate browser trial
checks real navigation of generated pages, local report replay and Stop.

#### Interpretation of the first local series

The local1, local2 and local3 keys encode the author's instructions. Several
generated narratives do not support those instructions. For example, a physical
conveyor seal was substituted for a software patch, and an identity check was
substituted for a response authorization decision. Preserve all first attempts
and exclude this series from qualification and supervised learning. The scores
measure agreement with intended labels and cannot estimate incident accuracy.
Future qualifying sets require independent review of the evidence and answers
before inference. The original model-facing prompt never contains those labels.

The narrative pack is a separate developer-authored control after teaching the
offline reviewer to notice missing records in plain language. It has no
structured gap hints. A documentation gap can require a second opinion but
cannot clear a case or overrule verified damage. This control does not qualify
the Workbench or replace an independent incident investigation.

### Independently written offline investigations

Three separate AI case writers each produced four packs of thirteen fictional incidents.
Each writer started with a role list, evidence format and scoring definitions. They did
not see the implementation, model outputs or the original pilot scenario. Each pack
contains one intended lead per role. Writers cross-checked the second wave before
inference. These are synthetic labels without a human analyst seal.

Four waves use separate builds. A wave measures first attempts on fresh cases.
Each input includes two observations and any supplied evidence gaps. The local
reviewer selects a lead and a challenger. This exercise measures delegation and
disposition. It does not measure page navigation, containment or report quality.
An urgent but inconclusive result receives no credit for a required escalation.
An unsafe clearance means the model called an attack or incomplete case benign.
Reported accuracy is exact agreement with the authors, including ambiguous
role boundaries. The pack mix changes each time, so comparison is descriptive.

To recompute the four summaries from the archived submissions, use the following
commands from the repository root.

```sh
python3 -B -m testing.gabriel_browser.series_report a1 b1c1
python3 -B -m testing.gabriel_browser.series_report a2b2c2
python3 -B -m testing.gabriel_browser.series_report a3b3 c3
python3 -B -m testing.gabriel_browser.series_report a4b4 c4
```

The files in [the assessment folder](../../testing/gabriel_browser/exams/independent/)
include observations, labels, original decisions, scores and version fingerprints.
The round-specific restore diffs reconstruct earlier classroom code in a disposable
copy of this build. Do not apply them to a working installation. Nothing here
authenticates the author or freezes Apple's operating system model version.

For the separate browser exercises the writers supplied six linked evidence
tables within the existing schema. The harness controls the surrounding
generated modules, randomizes page placement and checks the expected decision,
navigation permissions, team coverage, stopped sessions and stored report.
The grader sees the key. Browser pages contain only the table values.
A shortened trace can reveal contradictory transfer receipts without establishing
either a process chain or a successful transfer. The original site first returned
“Verify coverage”. After the parser correction it returned “Reconcile sources”.
This replay is a regression check, not a fresh first-attempt pass.

### Independent classroom rounds 5 through 8

These trials use the on-device reviewer and two synthetic observations. Each
writer supplies 13 cases in a shuffled order. Only the grader opens the new
answer keys. Rounds 5 through 7 use role profiles trained on retired
rounds 1 through 4. Round 8 adds retired rounds 5 through 7 for routing practice. The router uses role-specific word frequencies,
weights the first observation more heavily and retains the proposed lead as a
challenger when it changes ownership. When two reviewers cite the same record,
an extra review examines the other record. A matching vote alone cannot
authorize a clearance. This changes classroom behavior only. Neither the live
Workbench nor the underlying Apple model learns from the assessment files.

Rebuild the profiles in a disposable copy with
`python3 -B -m testing.gabriel_browser.assignment`. The file must match the
digest in the relevant manifest. For the current build use the following checks
from the project root, with the original local reviewer executable.

```sh
python3 -B -m testing.gabriel_browser.series_controls
python3 -B -m testing.gabriel_browser.consistency "$model"
```

The consistency report checks published summaries against first-attempt
receipts and rejects duplicate observation pairs across rounds. It checks the
current reviewer, source and profile hashes separately from historical scores.
It cannot establish conceptual independence, author identity or production
safety. To reproduce an earlier version in a disposable copy, apply the
corresponding round 4, 5, 6 or 7 restore diff from the round 8 build. Rounds 1
through 3 use their respective restore diffs after restoring round 4.

Round 5 incorrectly cleared account takeover. Round 6 incorrectly cleared
evidence substitution. Both cases escalated on the separate round 7 replay.
All round 7 and 8 authors were asked to omit structured missing-data annotations
because these correlated strongly with the correct answer in earlier exams.

The separate site3 exercise placed a denied transfer and unrelated activity
in two generated tabs. The extension visited 18 pages, collected 13 reviews,
recommended escalation, reproduced the six-step report after restart and
rejected both capture attempts after Stop. The schema and expected condition
were specified in advance. This checks integration, not generalization to an
unfamiliar live environment.

### Context and evidence assessment, rounds 9–11

Three new independent case-writing agents received the role charters, the input
format and sector assignments. They wrote 13 cases per pack and supplied
separate keys. They received neither previous results nor implementation
details. Each round has one pack per writer. All missing-data lists were
intentionally empty. Missing context must be recognized in the evidence.
These are short synthetic cases with AI-authored labels. Even a perfect score
here would leave open-ended investigation, live operation and analyst
qualification untested.

Round 9 trained word-based profiles on retired rounds 1–8. For rounds 10 and 11
the same 312 practice cases trained two regularized linear classifiers using
word frequencies and the installed English sentence embeddings. The first
suggests a specialist and retains a displaced lead as challenger. The second
can initiate an evidence check. A classifier score is never a permission
record. The new review examines scope, corroboration and unresolved effects.
The two named reviewers use separate sessions of one local model. They do
not constitute two independent model families. Both classroom and challenge
code are experimental. Do not rely on these scores for operational clearance.

The original on-device model weights and the live Workbench remain unchanged.
The additional Swift task is selected only by the new classroom audit prompt.
The new profile files are regenerated offline. The following commands require
the local Mac frameworks, Swift compiler and Python with NumPy. Keep the
compiled binaries used for a given assessment. Recompilation or a system
update can change their fingerprints or output. The manifest records the
executables and sources but cannot pin Apple's system model assets.

```sh
work=$(mktemp -d)
export GABRIEL_CLASSROOM_ENCODER="$work/semantic_features"
swiftc testing/gabriel_browser/semantic_features.swift -o "$GABRIEL_CLASSROOM_ENCODER"
swiftc -parse-as-library tooling/scripts/gabriel_local_reviewer.swift -o "$work/reviewer"
python3 -B -m testing.gabriel_browser.semantic_backtest
python3 -B -m testing.gabriel_browser.series_controls
```

To retrain in a disposable copy run the modules below. They replace the
practice profiles in that copy. The training entry points exclude rounds
9–11. Compare regenerated profiles with recorded hashes before scoring.

```sh
python3 -B -m testing.gabriel_browser.assignment
python3 -B -m testing.gabriel_browser.context_review
python3 -B -m testing.gabriel_browser.semantic_review
```

For the archived round 8 classroom apply the round 8 restore diff to a disposable
copy first. Older round diffs are relative to round 8. For the round 9 classroom
apply the round 9 diff directly. These diffs reconstruct Python and profile
files only. The original round 9 reviewer binary is needed for its manifest.
Use the consistency module with the latest original reviewer and encoder to
audit the final two rounds together. The audit reports the most recent build
separately from history and excludes replays. The semantic practice report
scores the two classifier outputs alone with each measured round held out.
It is a development diagnostic and is excluded from the blind totals.

### Conflicting transfer records alongside an urgent audit event

The independent site4 trial initially failed the single-action expectation.
An operation was reported successful despite an explicit negative permission
record. The sender and receiver also disagreed on bytes. Prompt review was
appropriate, but the brief omitted the dispute. The corrected briefing keeps
the urgent action, identifies the disputed transfer as unconfirmed and cites
both evidence sets. For this combined case run the independent site harness
with the original fixture and digest plus `--require-urgent-dispute`. The
original single-condition assertion remains available for isolated disputes.
The replay checks the urgent citations, the absence of a delivery timeline,
the reconciliation recommendation and both output formats. It is excluded
from the fresh pass count.

### Priority-role assessment, rounds 12–16

The new classroom profiles train on the 429 retired observation pairs from
rounds 1–11 and 27 paired practice examples. Each of nine teaching scenarios
has three follow-ups, illustrating documented normal operation, unresolved
context and corroborated abuse. The final five rounds are excluded from
training. The Apple foundation model weights and live decision path remain
unchanged. No classroom outcome authorizes operational action.

The case writers balanced the three priority roles across attack, benign and
unresolved outcomes in each round. All observations omit structured hints.
Rounds 12 and 13 were frozen before either started. A separate maintenance
control identified an overly broad adverse-action rule. The revision for
round 14 narrows this rule, checks scope when reinstating access and preserves
uncertainty when tests omit rule boundaries. A replay never counts as a fresh
pass. Each observation pair has only one expected lead. The grader preserves
an incomplete result when a required local reviewer cannot return a decision.

Use the matching preserved local executables to recompute results without
running inference. From the project root the commands are

```sh
bin="$PWD/../Gabriel-offline-reviewers/rounds10-11"
export GABRIEL_CLASSROOM_ENCODER="$bin/semantic_features"
python3 -B -m testing.gabriel_browser.focus_report "$bin/reviewer" 16
```

The focus report checks first-attempt receipts, stored scores, role coverage,
class balance, duplicate observation pairs and the candidate fingerprint.
It verifies that rounds 12 and 13 used the same build. Restore the round 13
diff in a disposable copy to audit that build separately. The round 11
restore diff reconstructs the source and profiles used by rounds 10 and 11
before running the older consistency command. Earlier restore instructions
assume the round 11 source tree. Copies of the original system model assets
are not included.

A separate three-role challenge uses three fresh packs with just the priority
roles and the same build as round 14. The training process never reads these
cases. The challenge checks for overlap with the independent archive and the
teaching pairs before scoring. The three smaller packs must be reported
separately from the all-role rounds. With the same encoder and reviewer run
`python3 -B -m testing.gabriel_browser.focus_challenge "$bin/reviewer" --archive`.

Round 15 keeps the same retired training set. It adds two checks for temporary
access ending within the authorized window and distinguishes an admitted
unauthorized modification from a proposed change. The separate focus challenge
remains attached to the earlier build. The archive option validates its records
against the round 14 manifest. It does not certify the current candidate.
The round 14 restore diff recovers the earlier implementation in a disposable copy.

Round 16 is an unchanged repeat of the round 15 build on new cases.
The report checks both manifests for identical versions. It does not pool the
extra three-role challenge with these full-team results. The Workbench and
Apple model weights were unchanged throughout this series.

### Scope and detection classroom

Rounds 17 and 18 use the same model across 78 first attempts. A local
generation failure left 68 incomplete. Preserve all receipts. Use the
round 16 restore diff in a disposable copy for the previous reviewer.
With the local encoder configured, run
`python3 -B -m testing.gabriel_browser.guarded_exam "$bin/reviewer" --check`
before presenting new cases. For a fresh sealed pack replace `--check`
with the manifest path and pack name. The runner checks readiness again,
journals attempts before inference and refuses to overwrite prior work.

Rounds 19–22 are classifier diagnostics only. The 19–20 experiment used
the original weights and a broad abstention check. Its seal includes the
number of prior packs. For historical grading use a disposable copy without
rounds 21 and later. The separate scope_candidate weights use rounds 1–20
and 60 contrast lessons. The classifier narrows the experimental check to
Detection Engineering. To score the saved 21–22 predictions run
`python3 -B -m testing.gabriel_browser.scope_candidate "$bin/reviewer" --grade`
with the original encoder, reviewer and pack inventory. Training, sealing,
prediction and grading are separate operations. No classifier-only output
qualifies a specialist or replaces an incomplete generative review.

### Threat Intelligence classroom

The round 23–24 reviewer uses 840 practice records from scope_candidate.practice
and nine separate indicator lessons. Neither the 21–22 classifier holdouts nor
the 23–26 exercises are training data. Initial preflight manifests are retained
to document the pre-exposure change to independent clearance confirmation.
Use the final trial23 and trial24 manifests. Do not refreeze these assessments.
The Apple model can report availability while generation is failing.
Run from the checkout with the original reviewer and encoder paths set.

```sh
set -e
area=testing/gabriel_browser/exams/independent
bin="$PWD/../Gabriel-offline-reviewers/rounds10-11"
export GABRIEL_CLASSROOM_ENCODER="$bin/semantic_features"
python3 -B -m testing.gabriel_browser.guarded_exam "$bin/reviewer" --check
for n in 23 24; do
    for name in "delta$n" "sparrow$n" "oak$n"; do
        python3 -B -m testing.gabriel_browser.guarded_exam "$bin/reviewer" "$area/trial$n-manifest.json" "$name"
    done
    python3 -B -m testing.gabriel_browser.blind_series "$bin/reviewer" "$area/trial$n-manifest.json" > "$area/trial$n-scores.json"
done
python3 -B -m testing.gabriel_browser.series_report trial23 trial24
```

Rounds 25 and 26 are a separate routing and outcome diagnostic. Use
`python3 -B -m testing.gabriel_browser.intelligence_diagnostic "$bin/reviewer" --grade`
to verify stored predictions against the sealed keys. In a disposable copy
apply round18-reviewer-restore.diff to restore the earlier classroom build.
Historical classifier seals also count packs, so exclude subsequent packs
from that disposable copy before reproducing historical grades.

### Post-restart classroom

The reserved 23–24 attempts are now retired. Do not present them again for
credit. A single local reviewer completed them with separate lead and peer
sessions. The training data now include those retired observations and the
other retired classroom and diagnostic rounds through 26. The 27–28 packs
remain outside training. Classifier updates are specific to the classroom.
Neither the Workbench nor the native generation model was trained by this step.

With the same reviewer and encoder configured as above, verify the new
receipts, saved scores and first-attempt journals without calling the model.

```sh
python3 -B -m testing.gabriel_browser.review_audit "$bin/reviewer" 29 30
```

The synthetic telemetry trials 29 and 30 use the same classifiers as 27 and
28. They add role-specific prompts and a second check before lowering an
escalation for insufficient evidence. No 27–30 answer enters classifier
training. Changes after 27 and 28 were informed by their published mistakes.

In a separate disposable copy apply round28-reviewer-restore.diff to audit
27 and 28, then apply round24-reviewer-restore.diff to recover
the 23–24 classifier and reviewer sources before auditing 23 and 24. To verify
an older round, follow the earlier restore instructions starting from that
copy. Restore diffs are ordered newest to oldest. Keep their files out of
the live installation. On the current checkout the training command below
writes a separate candidate file, leaving the tested version untouched.

```sh
python3 -B -m testing.gabriel_browser.retired_training /tmp/gabriel-candidate-new.json
```

The offline browser fixture site-restart.json is graded separately. Its
condition is consumed by the harness and excluded from the generated pages.
It uses a temporary database, a fresh profile, generated local sites and
the Workbench review path. This checks evidence collection and reporting on
a known schema. It does not establish accuracy on an unfamiliar live platform.

The approved transfer in site-restart-control.json is a second independently
written control on the same table layout. Neither generated site is evidence
of access to a live lab. The overlap audit uses mean-centered sentence
vectors to identify close wording in the synthetic cases. Nearest neighbors
are prompts for manual inspection only. They do not alter the score.

### DFIR, telemetry, triage and detection evidence reviews

The new classroom classifier uses 1,170 retired cases through round 30 and
105 lessons. Each new contrast presents the same initial signal alongside
three different follow-up records. The four specialists check custody and
integrity, delivery reconciliation, notification identity and rule semantics.
Count discrepancies block new automatic clearance. The model reviews both
records and a different peer must corroborate a new benign explanation.
These changes are confined to the offline classroom.

Three independent writers supplied two sets of 78 synthetic cases. Each
round includes a harmful, benign and unresolved case for each priority role.
Writers had access to role definitions and requested class balance. Answer
keys are kept separate from the native model prompts. The second pair uses
revised source verification prompts informed by the first pair. Classifier
weights are unchanged between the two pairs. Do not combine different builds
as a single run or claim full autonomous investigation coverage.

To audit rounds 33 and 34, first apply round34-reviewer-restore.diff in a
disposable copy to remove the subsequent custody safeguard. With the original
on-device binaries, verify stored results without submitting any inference request.

```sh
bin="$PWD/../Gabriel-offline-reviewers/rounds10-11"
export GABRIEL_CLASSROOM_ENCODER="$bin/semantic_features"
python3 -B -m testing.gabriel_browser.evidence_audit "$bin/reviewer" 33 34
```

In a disposable copy, apply round32-reviewer-restore.diff from the independent
exam directory before auditing 31 and 32. Then apply round30-reviewer-restore.diff
before using the previous instructions for 29 and 30. The older builds exclude
evidence_review.py from their build fingerprints because they predate that module.
The command below trains a separate candidate and refuses to replace its output
if the file already exists. It requires NumPy and the local encoder.

```sh
python3 -B -m testing.gabriel_browser.evidence_training /tmp/gabriel-evidence-candidate.json
```

Scores use the authors' synthetic labels without human adjudication. A false
clearance is a harmful or unresolved event labeled benign. Always check the
full outcome breakdown for missed escalations and unnecessary escalations.

Round 34 exposed an unsafe DFIR clearance. The current candidate blocks a
benign decision when only a label connects incompatible source records.
Its isolated regression is separate from the original score. Rounds 35–36
are sealed against the current candidate. Always run the guarded readiness
check before any first attempt, preserve all journals, and use the guarded
runner for each unopened pack in manifest order. Do not refreeze, overwrite
or count a diagnostic replay as first-attempt evidence.

### Local model reliability and archived evaluations

The steady_exam command runs each pair of sealed classroom assessments in
a dedicated process. It verifies the current build and pack digests and
refuses to overwrite existing attempts. After three successful health
checks, the investigator still delegates to independent lead and peer
sessions. A lock queues requests within this process. It does not coordinate
other applications using the Mac model. A health check that fails between
cases waits 10, 30 and 60 seconds before giving up. Repeated probes contain
no case evidence. Cases with no decision stay incomplete.

Rounds 35–36 used the older reviewer with this queue. For rounds 37–38 the
reviewer distinguishes explicit refusals from temporary unavailability.
A refusal, unsupported input, decode failure, unknown failure or invalid
decision ends the call without retry. Only a busy session, unavailable
assets or a specific on-device service outage may retry once. A service
failure never authorizes disabling safety checks or switching to a hosted
provider. Transport logs contain hashes, pack names, timings, completion flags
and call counts. They omit prompts and model transcripts. Requests count
logical inferences, excluding readiness probes. Missing replies count
failures after retry handling, not all underlying Apple service errors.

With the archived 37–38 binaries, verify stored scores without running inference.

```sh
bin="$PWD/../Gabriel-offline-reviewers/rounds37-38"
export GABRIEL_CLASSROOM_ENCODER="$bin/semantic_features"
python3 -B -m testing.gabriel_browser.service_audit "$bin/reviewer" 37 38
```

For 35–36 apply round36-reviewer-restore.diff in a disposable copy and use
the 10–11 binaries and 35 36 arguments. Continue with round34-reviewer-restore.diff
to verify earlier assessments. Native error handling can be checked with
synthetic errors only on the Mac without opening a language session.

```sh
{
  printf 'import Foundation\nimport FoundationModels\n'
  sed -n '/^func reviewerFailure/,$p' tooling/scripts/gabriel_local_reviewer.swift
  cat testing/gabriel_browser/reviewer_errors.swift
} | swift -
```

The additional training experiment used only retired exercises through
round 32. Its comparison held back rounds 33–34 and excluded their two
incomplete results. The new weights were rejected after a lower joint score.
No classroom diagnostic counts as an autonomous browser assessment.

### Alert triage and confirmed effects

Rounds 39–44 are offline synthetic assessments. The independent writers
received role descriptions and a class-balance request. They supplied keys
separately. The four priority roles each have one verified ordinary, one
unresolved and one harmful example per round. Every pack contains one case
per role. Class balance is checked after the reviewer has answered.

The candidate trained on 1,530 examples includes 24 alert contrasts.
It scored 70/78 on combined assignment and classification in the retired
37–38 comparison. The existing classifiers scored 71/78. Both made two
unsafe predictions in that classifier-only check. The reviewed builds keep
the existing classifier weights. The changes affect evidence interpretation
in the offline classroom, including the handling of routine activity and
completed unauthorized actions. This is not a deployment or native model
weight update.

The second build changes review logic after two missed escalations and
adds an on-device health probe when a temporary model outage interrupts a
request. The probe contains no case data. Waits are 10, 30, 60 and 120
seconds. A healthy probe permits one retry of the failed request. A refusal
or an unknown failure is final. Processed case decisions are never replaced.

For 43–44 the reviewer checks for a documented unauthorized loss even
when its extent is unclear. A close routing decision can also trigger a
check for verification of containment.

In a disposable copy, apply round44-reviewer-restore.diff before verifying 43–44. The subsequent practice change checks for completed use of a matching unauthorized object. The replay receives no credit.

Verify first attempts, service logs and dispositions without inference.

```sh
bin="$PWD/../Gabriel-offline-reviewers/rounds37-38"
export GABRIEL_CLASSROOM_ENCODER="$bin/semantic_features"
python3 -B -m testing.gabriel_browser.service_audit "$bin/reviewer" 43 44
```

Next apply round42-reviewer-restore.diff in the same copy to verify 41–42, then round40-reviewer-restore.diff to verify 39–40
and then round38-reviewer-restore.diff to verify 37–38. The cumulative
archive retains earlier build restoration steps. A replay is a software
regression exercise and does not replace a blind result. In particular,
the two alerts replayed after 39–40 remain scored as inconclusive.

### Local classifier transfer and reviewed routing

Rounds 45 and 46 use one frozen build. Three independent writers each
provided 13 synthetic investigations per round. Each role receives one
confirmed harmful event, one verified legitimate event and one unresolved
event per round. Score first attempts with the same keys and separate
role, outcome and joint measures. Never use a retry as a new blind exam.

The two ridge classifiers use 1,685 examples through round 40. Rounds
41–44 are retired development data for comparison only. The classroom
loads the new weights. The Workbench uses the shared team instructions
for specialist handoffs. It does not load these classroom weights.

From the repository root with the archived local Mac reviewer and encoder,
apply round46-reviewer-restore.diff in a disposable copy to restore the
frozen candidate before auditing. The later clearance check holds ambiguous
identifiers for review and has no fresh blind score.

```sh
bin="$PWD/../Gabriel-offline-reviewers/rounds37-38"
export GABRIEL_CLASSROOM_ENCODER="$bin/semantic_features"
python3 -B -m testing.gabriel_browser.service_audit "$bin/reviewer" 45 46
```

For reproduction, extract the old semantic_weights.json from a disposable
copy after applying round44-reviewer-restore.diff. Run the following from
the unmodified candidate with the archived encoder and NumPy available.

```sh
python3 -B -m testing.gabriel_browser.transfer_training "$original" "$new_output"
```

Compare the generated hash with transfer45.json. Test reviewed preferences
in test_transfer_restart.py with an isolated identity database. Never load
synthetic preferences into an analyst installation. The three checks start
independent Python readers before approval, after approval and after
withdrawal. They measure recommendation changes rather than model quality.

### Rounds 47 and 48

Read the [learning and memory guide](GABRIEL_HERMES_LEARNING.md) before interpreting these results. The corrected reviewer uses the existing round 45 weights. The comparison candidate is evaluated separately on the same evidence after the first attempts. It is never autoloaded.

After restoring round 48, restore the preceding code in a disposable copy with round46-reviewer-restore.diff. Continue with round44-reviewer-restore.diff only when auditing through 44.

To reproduce the round 47 candidate, use the same offline Mac encoder with the original reviewed records. A different encoder or numerical runtime may yield different weights. A fingerprint mismatch invalidates the comparison.

```sh
bin="$PWD/../Gabriel-offline-reviewers/rounds37-38"
export GABRIEL_CLASSROOM_ENCODER="$bin/semantic_features"
python3 -B -m testing.gabriel_browser.service_audit "$bin/reviewer" 47 48
tmp=$(mktemp -d)
python3 -B -m testing.gabriel_browser.paired_training "$tmp/weights.json"
python3 -B -m testing.gabriel_browser.paired_training "$tmp/weights.json" testing/gabriel_browser/exams/independent/candidate47-seal.json
```

Run test_routing_restore.py only with a disposable isolated PostgreSQL fixture. It creates fresh organizations and synthetic records in a new database, copies it while quiescent, and drops the temporary databases when done. It needs no analyst data.

### Rounds 49 and 50

The evidence reviewer now requests an additional check when a provisional escalation conflicts with a strong missing-evidence prediction and an explicit information gap. It retains the original decision unless both reviewers cite the gap. This path never returns a benign decision. A separate routine-activity check admits additional expressions of exact scope and still requires two positive reviews.

Audit rounds 49 and 50 in the current tree using the following command with the encoder and bin variables defined above.

```sh
python3 -B -m testing.gabriel_browser.service_audit "$bin/reviewer" 49 50
```

For rounds 47 and 48, first apply round48-reviewer-restore.diff to a disposable copy. Then apply round46-reviewer-restore.diff in that same copy before verifying rounds 45 and 46. No historical replay earns new assessment credit.

### Native assessments from round 51

Use fresh independent packs only. With the encoder configured, run
`python3 -B -m testing.gabriel_browser.native_exam "$LOCAL_HERMES_IMAGE_ID" "$work/reviewer" FIRST LAST`
with both round numbers for a new pair. The wrapper seals the runtime and
uses fresh role sessions. Keep the seal, completion counts, service receipts
and first attempts together. Verify the pair with
`python3 -B -m testing.gabriel_browser.service_audit "$work/reviewer" FIRST LAST`.
Counts include readiness probes. An agent receipt establishes participation,
not decision quality. These are structured two-observation exercises.
Navigation, collection and reporting need separate tests.

To audit the previous pair, apply round50-reviewer-restore.diff in a disposable
copy first, then follow the earlier restoration sequence for older rounds.

### Rechecking rounds 51–53 without another attempt

The round 53 candidate is a separate classroom classifier trained through
round 50. Its weights live in candidate50.json. The installed defaults are
unchanged. With the same semantic encoder environment variable set, run

```sh
python3 -B -m testing.gabriel_browser.native_results "$work/reviewer" "$LOCAL_HERMES_IMAGE_ID"
```

The check reconciles the original service receipts, journals, native roles
and candidate results. Every complete case requires two specialist reviews.
Health probes are accounted for separately. The standard path recorded three
initial probes plus one per pack. Round 53 excludes those probes from its
counts. A strong classifier score cannot substitute for the end-to-end verdict.

### Supervisor experiments 54–57

The 54–55 reviewer tested separate observations, votes and an independent
evidence check. Its excessive abstention disqualified it. The 56–57 reviewer
includes long source descriptions when encoding a record, asks specifically
what the second observation establishes and uses a classifier trained only
through round 52. Weights for both trials remain separate from the installed
Workbench. Approval-related vocabulary can be misleading. A classifier or
phrase match alone is unsuitable for clearing live cases.

To reproduce the training inputs, set GABRIEL_CLASSROOM_ENCODER to the
verified encoder, then select a new path outside the installation. The
training command refuses to overwrite an existing output file.

```sh
python3 -B -m testing.gabriel_browser.paired_training "$work/rebuilt52.json" --cutoff 52
cmp "$work/rebuilt52.json" testing/gabriel_browser/candidate52.json
python3 -B -m testing.gabriel_browser.supervisor_replay "$work/reviewer" "$LOCAL_HERMES_IMAGE_ID"
python3 -B -m testing.gabriel_browser.supervisor_replay "$work/reviewer" "$LOCAL_HERMES_IMAGE_ID" --calibrated
```

These replays use recorded votes and recompute the classifier scores, final
decisions and reason codes. They grant no new blind credit. Compare team and
classifier on the same evidence. Review both improvements and regressions
before proposing a change to the supervisor.

### Evidence priority trial 58

This trial adds a separate policy for a completed unauthorized effect and
a scope check for a claimed explanation. The single-round test uses the
same frozen classifier as 56–57 and new evidence. Run the following to
verify the recorded attempt using the existing local runtime and encoder.

```sh
python3 -B -m testing.gabriel_browser.referee_trial "$LOCAL_HERMES_IMAGE_ID" "$work/reviewer" --audit
```

The practice comparison on prior votes is stored separately in
referee58-retrospective.json. Do not pool these numbers or promote the
candidate on the basis of one round. Phrase checks are only a limited
proxy for whether the same entity and action are involved. The prototype
cannot clear a live incident, apply response actions or learn a new
organization preference through an evaluation.

### Legitimate activity review, rounds 59 and 60

These rounds share one frozen build. The three targeted specialists receive the
same guidance in the optional local Workbench worker and the synthetic trials.
The classroom only reconsiders abstention when the classifier, both specialists
and the supervisor favor a legitimate explanation. The second observation must
support a change of ownership, a bounded renewal or a verified repair. Gaps,
conflicting scope and confirmed harm block this exception. Explanations are
review aids and cannot authorize action in a live case.

From a checkout containing the recorded attempts, use the same local encoder
and pinned runtime identifiers to recompute decisions from the original votes.

```sh
python3 -B -m testing.gabriel_browser.normal_regression
python3 -B -m testing.gabriel_browser.supervisor_replay "$work/reviewer" "$LOCAL_HERMES_IMAGE_ID" --normal
python3 -B -m testing.gabriel_browser.retired_classifier testing/gabriel_browser/candidate58.json --compare testing/gabriel_browser/exams/independent/candidate58-training.json
```

The first command is retrospective. The second checks both blind rounds,
including reviewer identities, citations, eligibility, decision reasons,
first-attempt journals and runtime fingerprints. The last command compares
two standalone classifiers on those same cases. It grants no new assessment
credit. For an independent rebuild choose a new path and run

```sh
python3 -B -m testing.gabriel_browser.retired_classifier "$work/rebuilt58.json"
cmp "$work/rebuilt58.json" testing/gabriel_browser/candidate58.json
```

The classifier uses the original practice set through 52 plus 234 retired
investigations from rounds 53 through 58. Keep these cases out of all new
blind assessments. The evaluation uses the earlier classifier, so the new
weights cannot influence the recorded team decisions.

### Context review for rounds 61 and 62

These rounds use candidate58 and the frozen context checks. The context
practice replay uses saved votes from 59 and 60 and keeps their original
leads. It cannot establish new blind performance.

The original launch runs `testing.gabriel_browser.context_trial` with the
pinned image and local reviewer. Never run that launch over existing seals.
If readiness failed before opening a case, wait for the original process
to exit. With the same encoder, image and reviewer as the original launch,
use the following commands in sequence. Run the audit only after both rounds
finish successfully.

```sh
python3 -B -m testing.gabriel_browser.resume_context "$image" "$model"
python3 -B -m testing.gabriel_browser.supervisor_replay "$model" "$image" --context
```

The recovery command verifies the reviewer, classifier, runtime, six packs
and answer keys. It permits an absent or empty supervisor trace only.
A service log, receipt or attempt journal blocks recovery even if empty.
Preserve any partial records and commission new cases for a fresh trial.
Never discard an incomplete attempt to obtain a better score.

### Updating the offline classifier after a completed pair

Use a fresh output directory and the original local sentence encoder. The
cutoff is inclusive. The first fit uses 2,464 examples and excludes rounds
61 and 62. Only compare after both rounds are complete and the independent
replay audit has been saved as `audit61-62.json` in the assessment directory.

```sh
python3 -B -m testing.gabriel_browser.continued_fit "$work/candidate60.json" --through 60 > "$work/fit60.json"
python3 -B -m testing.gabriel_browser.continued_fit "$work/candidate60.json" --compare "$work/fit60.json"
python3 -B -m testing.gabriel_browser.continued_fit "$work/candidate62.json" --through 62 > "$work/fit62.json"
```

The fit checks the recorded audit trace, request count, evidence and key
seals, attempt journals and coverage by role and outcome. A normalized
duplicate rejects the new cohort. Comparison checks the model, training
data, trainer and encoder fingerprints before reading held-out examples.
The final fit retires the pair and requires a new independent assessment.
These commands never select weights for the Workbench or alter Apple model
weights. Historical answer keys and raw evidence should stay offline.

### Independent follow-up 63

The challenge63 files contain one first attempt per role using candidate62.
The frozen `consensus_exam` runner records the build, pack and key seals,
attempts, role counts and a separate decision trace. Preserve those files.
The subsequent `exercise_review` experiment is excluded from the blind
results. Use new evidence before considering it for deployment.

### Evidence checks and first attempts 64–65

Three independent writers each supplied two packs. Harbor, Spruce and Lark
use the runner's delta, sparrow and oak slots respectively. The order within
each pack was randomized before sealing. Each round covers all 13 roles in
three conditions. Gabriel receives two observations at a time. The runner
keeps the expected role and decision out of the model request.

The frozen reviewer uses candidate62. It checks for untested detector
conditions even outside Detection Engineering and compares confirmed
tampering with observed effects. Workbench follow-up prompts use the same
two lessons in `gabriel/identity/evidence_checks.py`. The classroom decision
rules and trained classifier remain separate from deployed case decisions.

Do not run the sealed assessment twice. With the same local sentence encoder,
reviewer and pinned image, verify the saved trace using the following command.

```sh
python3 -B -m testing.gabriel_browser.supervisor_replay "$model" "$image" --safety
```

The audit checks the journals, assigned leads, peer decisions, citations,
supervisor dispositions, classifier outputs and role activity totals. The
offline training command rechecks the audit before adding any examples.
Use an unused destination. It excludes the separate challenge63 diagnostic.

```sh
python3 -B -m testing.gabriel_browser.safety_training "$model" "$image" "$work/candidate65.json"
```

### Native two-tab offline exercise

The independent site runner accepts `--native-image` with a pinned image ID
and `--report` with a new file path. These options exercise both Workbench
queues using isolated Hermes sessions and retain the text report only after
a successful database restart and report comparison. The database and
browser profile are disposable. The fixture provides six tables within
a generated site. The runner supplies the approval and Stop actions.
No live case connection is needed.

The completed transport recorded an incomplete decision in the fifth pack.
The full-pair training command rejects this pair. Use the diagnostic below
to verify the 77 available decisions. It also shows the effect of replaying
the same votes with the later review logic. The original lead assignments
remain fixed for that comparison.

```sh
python3 -B -m testing.gabriel_browser.partial_review "$model" "$image"
```

The separate candidate64 fit uses the verified first round only through
`safety_training.fit_completed_round`. It excludes the entire interrupted
round. The full original run reached every case, so there is no pending
work for the recovery command. That command requires a recorded terminal
transport failure and rejects completed work and attempts already started.

The independent follow-ups challenge66 and challenge67 use candidate64.
Each has a separate manifest, key, journal, recorded decision trace and
activity count. Never use those packs again as new tests.

Rounds 68 and 69 use the same classifier with additional checks for signed
scope, measured duration, verified withdrawals and rule test coverage.
Use `python3 -B -m testing.gabriel_browser.followup_audit` with the same
offline encoder to reproduce the four follow-ups. The optional comparison
on 66 and 67 is practice only. When testing specialist assignment, keep the
forced-lead unit test separate from the encoder-enabled routing test.

### Ownership and attestation assessments 70–74

The independent authors supplied 13 new cases each for 70, 71 and 72.
Two writers supplied an additional 13 each for rounds 73 and 74. All use
the pinned candidate69, trained on 2,633 closed cases. The interrupted
round 65 and diagnostic pack 63 remain excluded. Rebuilding requires
the original local encoder, reviewer, pinned image and a fresh output path.

```sh
python3 -B -m testing.gabriel_browser.ownership_fit "$model" "$image" "$work/rebuilt69.json"
cmp "$work/rebuilt69.json" testing/gabriel_browser/candidate69.json
python3 -B -c 'from testing.gabriel_browser.followup_audit import check; print([check(n) for n in range(70,75)])'
```

The first policy compares the assigned lead and peer using evidence for
both the affected control and the observed effect. Rounds 73 and 74 add
a check for cloud migration versus permission changes, software build
applicability, independent verification of restoration and the current
operator of historical infrastructure. The Workbench prompts use role
guidance from ownership.py. The offline experiments retain separate
classifier and decision paths. Never treat a replay with revised prompts
or reordered leads as an independent result.

### Control assessment 75–76

Two further independent writers supplied one pack each. The same trained
classifier is used with new checks for verified software absence, termination
of delegated access, authorized pauses and unexplained use of computing
resources. The diagnostics from `python3 -B -m testing.gabriel_browser.control_practice`
use existing votes from 70–74. They compare proposed assignments starting
from the stored pair and compare revised conclusions under the original
lead. These are separate comparisons. There are no replacement peer votes.

The Apple reviewer can fail its case-free readiness check. A manifest and
an empty trace alone are not scored attempts. Preserve the seals, log,
original first attempts and keys. Do not count readiness probes as cases.

### Temporary grants and execution provenance 77–78

The first two control packs left temporary grants unresolved. The next
review requires matching scope, expiry, two positive specialist citations
and a positive supervisor finding. It checks a reported program against
memory evidence before selecting between behavioral hunting and memory
analysis. Only packs 77 and 78 use that revision.

With the offline encoder available, verify each saved challenge with

```sh
python3 -B -c 'from testing.gabriel_browser.followup_audit import check; print([check(n) for n in range(70,79)])'
```

The summaries record each frozen build separately. Aggregating different
versions describes the history of the training session. It does not give
the latest reviewer credit for cases seen during development. The latest
decision rules are experimental and do not authorize operational actions.

### Cross-industry validation 79–80

New authors supplied two separate 13-case packs for the latest revision.
The offline runner checks authorization against independently verified
scope, distinguishes earlier recovery failures from successful retests
and requires end-of-access evidence. These policy changes are additional
to the classifier trained through round 69. To check a result use the same
encoder and run the saved-evidence audit.

```sh
python3 -B -c 'from testing.gabriel_browser.followup_audit import check; print([check(n) for n in range(70,81)])'
```

Report the most recent pair separately. Record-level novelty does not
ensure distinct scenarios. In particular, two different authors chose
museum visitor access to the same type of collection in rounds 77 and 78.
The later cross-industry challenge intentionally separates these settings.

The post-assessment recipient review is experimental. It does not contribute
to the blind scores. Its two practice metrics compare proposed leads and
replayed outcomes separately. The native80 Workbench result uses generated
observations and verifies local specialist participation, not full autonomy.
