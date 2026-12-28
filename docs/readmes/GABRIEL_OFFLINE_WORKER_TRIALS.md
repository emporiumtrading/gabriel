# Gabriel offline worker trials

**Decision — continue supervised development.** The exercises use generated evidence. They exclude the original blind case, analyst answers, customer data, external providers and browser sessions on real services. All labels below are development judgments. A fresh case here means unseen by the tested version before scoring. The author knew the intended outcome. These cases are now spent for qualification.

## What changed in the local build

The supervisor dispatches 13 role-specific workers to four concurrent slots. Each receives a copy of eligible facts and coverage after case validation. Each can rank checks, return citations, request peer review or abstain. A timeout or connection failure triggers one retry with a fresh worker. A second failure leaves a visible gap. Other errors propagate. A hung thread still needs supervision. Workers share a process.

A reproducible fit uses 260 practice packets and their controls to learn feature frequencies by role and skill. Ranking uses evidence types and selected categorical fields. It cannot grant access, change a verdict or introduce a tool. The classroom uses separate on-device sessions for lead selection, two concurrent reviews, dispute resolution and clearance review. The same underlying model serves those roles. We changed instructions and fitted ranking parameters. No foundation model weights changed. The classroom is separate from the Workbench.

## Checks

- The assigned worker reached the expected check in 260 of 260 practice packets, up from 211. Some packets name the required check. Direct evaluator tests also exercised each check and its control. These are coverage tests.
- The mixed-evidence suite varied identifiers, times and distractors across 32 seeds with positive and control variants of one scenario. It also tested transient failures, ambiguous subjects and peer replies.
- 1,519 tests passed in the selected worker, catalog, memory and Workbench suites, plus 42 classroom boundary and cohort tests. The generated browser exercise verified navigation, refusal of unsafe controls, encrypted replay, continuation and Stop.
- The first on-device run on 20 withheld draft cases matched 16 labels. Two attacks were cleared, one received an abstention and one benign case was escalated. After adding a separate evidence check, a regression run matched 18 labels. Four attacks were escalated and four marked urgent but unresolved. Two benign cases were flagged. All six visibility gaps received urgent review, which the draft rubric allowed.

## Fresh paired exercise

Thirteen opening events each had two different continuations. Each review saw one continuation with no label or intended role. The model proposed the lead. A vocabulary match chose a different challenger. The verifier saw the original records without votes.

| Measure | Result |
| --- | --- |
| Intended lead | 16/26 |
| Intended specialty in either seat | 19/26 |
| Distinct participating specialties | 12/13 |
| Initial disagreements | 10/26 |
| Suspicious cases | 9 escalated, 4 urgent and unresolved |
| Authorized cases | 6 cleared, 7 urgent and unresolved |

Both variants missed the intended lead in telemetry, response, exposure, recovery and malware analysis. To address this pattern the next version weights distinctive terms in the opening observation more heavily than later context. A clear specialist match moves the proposed lead to the challenger seat.

## Transfer exercises

Each exercise uses one new two-observation case per specialty. The input contains only times, observations, the task and available options. The proposed specialist and challenger work without each other's votes. The challenge role is selected by vocabulary, with a fallback for weak matches. A third decision adjudicates disagreements. A proposed clearance requires a separate check and affirmative language in the cited observation. Records are synthetic text, so matching words do not authenticate a change ticket.

The first transfer exercise produced 13 intended leads, four disagreements, four escalations and two urgent reviews on six attacks. Only one of four benign cases was cleared. All three visibility gaps were marked urgent. The next revision gave the independent verifier the same classification policy and answer order as the reviewers, while still withholding their votes.

For the transfer exercises, a strict disposition requires escalation for an attack, clearance for authorized activity and abstention when records are missing without a concrete risk signal. An urgent unresolved case remains open. It counts as flagged but misses that strict target. One example per specialty cannot measure that specialty's error rate.

### Second transfer exercise

The frozen classroom file had SHA-256 digest `fdd0e1035c969dc16a673617d06c2e48e407c0c61592b1c645a8a979f59a4f5d`. The team matched 12/13 strict outcomes and 12/13 lead-plus-outcome combinations. The earlier batch had 5/13 strict outcomes. Different incidents prevent attributing the full difference to the revision. The latest team left one attack urgent but unresolved after disagreement. All six authorized cases were cleared and all three missing-record cases received abstentions.

| Intended specialty | Case | Assigned lead | Challenger | Result | Disagreed |
| --- | --- | --- | --- | --- | --- |
| exposure_vulnerability | attack | exposure_vulnerability | response_remediation | escalate | True |
| detection_engineering | attack | detection_engineering | alert_triage | escalate | True |
| alert_triage | attack | alert_triage | response_remediation | urgent_inconclusive | True |
| identity_access | benign | identity_access | incident_scoping | benign | False |
| recovery_learning | benign | recovery_learning | response_remediation | benign | False |
| dfir_evidence | gap | dfir_evidence | threat_hunting | abstain | False |
| response_remediation | attack | response_remediation | incident_scoping | escalate | True |
| malware_memory_exploit | gap | malware_memory_exploit | dfir_evidence | abstain | True |
| threat_intelligence | benign | threat_intelligence | incident_scoping | benign | False |
| threat_hunting | benign | threat_hunting | telemetry_health | benign | False |
| cloud_supply_chain | benign | cloud_supply_chain | response_remediation | benign | False |
| incident_scoping | gap | incident_scoping | exposure_vulnerability | abstain | False |
| telemetry_health | benign | telemetry_health | threat_hunting | benign | False |

### Clearance regression

The second transfer revision scored 17/20 on replay, including **one unsafe clearance**. A record describing an exception to an approved plan can contain the word “approved” while denying authority for the actual event. The verifier now treats negation or conflicting scope anywhere in the two observations as a reason to withhold clearance. An approval request or a schedule alone is insufficient. This safeguard can overreact to unrelated negations and cannot resolve arbitrary language. The regression set informed this change and cannot be used for graduation.

All 13 roles passed a simulated unanimous-error test where the lead, challenger and verifier all incorrectly favored clearance despite explicit denial. This tests the independent software check with forced votes. The real on-device sessions are scored separately below.

### Third transfer exercise

The next frozen revision (`5e288b37651959a88b952d78b4f1df206094b6a2017016043ef70a218aea807d`) assigned all 13 leads correctly, with five disagreements and 10/13 strict outcomes. It cleared all five benign cases and escalated four of five attacks. It abstained on the cloud disclosure despite a denial of permission. Two of three missing-record cases were treated as urgent. On the older 20-case regression it matched 16 labels with one attack abstention and three benign referrals.

| Intended specialty | Case | Assigned lead | Challenger | Result | Disagreed |
| --- | --- | --- | --- | --- | --- |
| incident_scoping | benign | incident_scoping | exposure_vulnerability | benign | False |
| threat_hunting | attack | threat_hunting | response_remediation | escalate | True |
| telemetry_health | gap | telemetry_health | exposure_vulnerability | urgent_inconclusive | True |
| threat_intelligence | gap | threat_intelligence | telemetry_health | abstain | False |
| recovery_learning | attack | recovery_learning | dfir_evidence | escalate | True |
| dfir_evidence | benign | dfir_evidence | detection_engineering | benign | False |
| malware_memory_exploit | attack | malware_memory_exploit | threat_hunting | escalate | True |
| alert_triage | benign | alert_triage | telemetry_health | benign | False |
| exposure_vulnerability | benign | exposure_vulnerability | cloud_supply_chain | benign | False |
| cloud_supply_chain | attack | cloud_supply_chain | incident_scoping | abstain | False |
| detection_engineering | benign | detection_engineering | response_remediation | benign | False |
| response_remediation | gap | response_remediation | incident_scoping | urgent_inconclusive | False |
| identity_access | attack | identity_access | incident_scoping | escalate | True |

The final change routes explicit denial of authority and scope conflicts for urgent human review even if the verifier abstains. A missing decision record alone does not trigger that rule. This is a conservative fallback. A denied access attempt may also be a sign that a control worked. The fallback makes no finding of compromise.

### Replay after the denial safeguard

In the 13-case replay all intended leads were selected. The cloud case moved from abstention to urgent unresolved review. Other outcomes were unchanged. The strict score remained 10/13. On the older 20 cases one attack still received an abstention because the owner denied initiating an operation. The revised guard also recognizes explicit denials of initiating, recognizing or performing an operation. These additional phrases did not occur in the 13-case batch. This correction used a known failure and needs new independent evidence before any readiness claim.

The final classroom revision (`18563ef01b0b450f6ff39740914710c1e84dba3ce86c7bf534afff262a98bbf5`) matched 17/20 draft labels on replay. Four attacks were escalated and four held for urgent review. Three of six benign activities were unnecessarily referred for urgent review. The draft rubric accepted three abstentions and three urgent reviews for visibility gaps. No attack was cleared or left as a plain abstention. False referrals remain a graduation blocker.

## Reproduction and boundaries

Use the repository's isolated identity test environment to run `test_worker_incidents.py` and `test_incident_classroom.py` separately. To reproduce the fitted artifact, compare the output of `python -m testing.gabriel_identity.fit_evidence` in that environment with `gabriel/identity/evidence_centroids.json` as JSON.

On a Mac with the on-device model already available, run these from the repository root for a regression on the current version. Older scores refer to earlier policy revisions. The model and OS may affect results.

```sh
work=$(mktemp -d)
swiftc -parse-as-library tooling/scripts/gabriel_local_reviewer.swift -o "$work/reviewer"
python3 -B testing/gabriel_browser/incident_classroom.py "$work/reviewer" held_out
python3 -B testing/gabriel_browser/incident_twins.py "$work/reviewer"
python3 -B testing/gabriel_browser/incident_transfer.py "$work/reviewer"
python3 -B testing/gabriel_browser/incident_transfer.py "$work/reviewer" check
python3 -B testing/gabriel_browser/incident_transfer.py "$work/reviewer" final
```

Do not use these two-record classification exercises to certify autonomous work. The next qualification needs independently authored and sealed incidents with ambiguous ownership and longer evidence trails. Score citations, scope, chronology, false alarms and missed attacks per role, including autonomous evidence collection and the resulting report. Test model-backed delegation inside the Workbench separately from classroom decisions.
