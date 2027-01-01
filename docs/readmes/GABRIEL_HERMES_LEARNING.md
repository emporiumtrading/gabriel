# Gabriel · How to improve Hermes without losing reviewed knowledge

## What the current build actually learns

Gabriel uses a pinned Hermes Agent v0.22.5 supervisor. The upstream project has continued to change. Treat today's documentation as design guidance and check compatibility against the pinned code before enabling a feature.

| Layer | What survives | What that establishes |
|---|---|---|
| Hermes invocation | Both [runtime](../../gabriel/hermes/runtime.py) and [local supervisor](../../gabriel/hermes/local_supervisor.py) set skip_memory, skip_background_review and disable checkpoints. | The generic Hermes home is not Gabriel’s authoritative store. A larger conversation window cannot recover lost evidence. |
| Reviewed history | [Gabriel memory](../../gabriel/identity/memory.py) checks reviews, access, retention and encrypted source integrity. Performance cases exclude history. | A reference is historical context. Require present evidence to substantiate current harm. |
| Specialist preferences | [Routing](../../gabriel/identity/route_learning.py) groups reviewed examples by source case. At least four eligible cases and leave-one-out performance above the default are required. | A preference may guide a tie between eligible choices. Evidence and conflicts take priority. No additional permission is granted. |
| Procedural knowledge | [Shared lessons](../../gabriel/identity/team_instruction.py) give role guidance. [Adaptive skills](../../gabriel/identity/adaptive_skills.py) compile bounded, case-local data rules and check them against mutations. | Passing a local rule check does not make it a trusted cross-case procedure. |
| Classifier training | [Offline training](../../testing/gabriel_browser/paired_training.py) fits specialist and disposition classifiers on retired synthetic examples. | Updating these weights leaves the Hermes foundation model and deployed Workbench unchanged. |

**Recommendation.** Keep Gabriel’s reviewed history authoritative. Give the supervisor a small, read-only selection of currently eligible facts and skill versions for each task. Do not switch on a second unscoped memory writer. Upstream [persistent memory](https://hermesagent.com/docs/user-guide/features/memory) separates durable notes from session search. Gabriel can borrow that separation while preserving its own access checks.

## Avoiding loss and accidental forgetting

First determine which failure happened. These checks are proposed operational controls unless marked as tested.

| Symptom | Diagnostic | Safe response |
|---|---|---|
| Record disappeared after a restart | Compare organization, case, key version, database identity, evidence volume and last known review epoch. | If an expected populated store looks empty, pause writes. Never silently initialize it or let an empty snapshot replace a known good one. |
| Record exists but Gabriel cannot recall it | Check scope, expiry, approval, correction, forgetting, source integrity and retrieval limits. Test a known authorized reference after restarting. | Respect an intentional withdrawal. Repair retrieval only when policy permits access. |
| Memory changed during summarization | Compare the source revision read by the summarizer with the current revision. | Reject stale updates, preserve prior versions and require review for a destructive reduction. Never allow an agent summary to overwrite original evidence. |
| A skill stops appearing | Check version, eligibility, archive state and fresh task context. | Restore a reviewed version after regression checks. Keep rarely used emergency procedures protected from automatic archival. |
| A restored copy recalls a revoked preference | Compare its snapshot time against an independent, protected record of invalidations. | Quarantine until later withdrawals, access revocations, expirations and retention decisions are reconciled. Keep minimal deletion metadata, never forgotten content. |

Operators have reported [restart-related overwrites](https://github.com/NousResearch/hermes-agent/issues/2670), [empty profile files after consolidation](https://github.com/NousResearch/hermes-agent/issues/103419) and [duplicate skills and fragmented notes](https://www.reddit.com/r/hermesagent/comments/1vgatf9/). These are failure scenarios to test. They do not diagnose Gabriel or establish which current versions are affected.

### Backup and restoration

1. Select a maximum acceptable loss interval and recovery time. Schedule backups inside the loss interval and before upgrades. Gabriel’s [installer](../../tooling/scripts/gabriel_install.py) stops services during backup. Plan a maintenance window.
2. Keep the database dump, encrypted evidence and authenticated manifest together. Retain the corresponding keys separately under controlled access. Preserve the exact build, approved skill revisions, local classifier weights and their provenance. Verify all components before retiring an older copy.
3. Maintain an encrypted independent offline copy with restricted deletion rights. A second file on the same disk does not protect against disk failure. Test a restore onto isolated storage with no provider access. See [CISA’s recovery guidance](https://www.cisa.gov/sites/default/files/2023-10/StopRansomware-Guide-508C-v3_1.pdf).
4. Verify record counts, document integrity, active grants, key readability, skills and a known routing example. Test missing evidence, incorrect keys and revoked access. Record elapsed time and snapshot age. Never restore over the only live copy.
5. For shorter recovery intervals evaluate [PostgreSQL point-in-time recovery](https://www.postgresql.org/docs/16/continuous-archiving.html) with coordinated evidence versions and key retention. A database rollback alone can leave evidence and permissions inconsistent.

The [upstream Hermes backup](https://hermesagent.com/docs/user-guide/backup-and-transfer) can include login material. It is sensitive and insufficient to recover Gabriel’s separate database and evidence. No backup schedule, external storage or production restore was configured during this investigation.

**Tested locally.** The [recovery drill](../../testing/gabriel_identity/test_routing_restore.py) copies a quiescent synthetic PostgreSQL database within a disposable cluster and separately copies its encrypted objects. It confirms four eligible references per specialist, excludes one withdrawn reference per specialist and rejects an incorrect key or missing files. It tests withdrawals made before copying. It does not exercise an independent disk, installer archive restoration or reapplication of later withdrawals.

## A learning cycle for all 13 specialists

1. **Capture a decision record.** Save the question, evidence references, source times, eligible skills, role choice, counterevidence, outcome and unresolved checks. Never store raw credentials, unrelated tab content or private reasoning. A new session should reconstruct what was established, what remains open and why. [Anthropic’s long-running agent article](https://www.anthropic.com/research/effective-harnesses-for-long-running-agents) describes how handoffs help across context boundaries.
2. **Classify the error.** Separate evidence discovery, routing, timing, source reliability, skill execution, response and reporting errors. A correct answer with a wrong lead still fails joint scoring. An outage is an incomplete attempt. Preserve the first attempt.
3. **Teach the smallest relevant lesson.** Use matched examples where the same signal has verified authorization, unresolved authority or confirmed adverse effect. For containment, compare the action with the issuing authority and exact target. For intelligence, check ownership at event time. For hunting, seek independent observations that distinguish ordinary administration from confirmed misuse.
4. **Develop a skill candidate.** Start with the closest existing procedure and record the missing behavior. Define owner, reviewer, inputs, required evidence, scope, stop conditions, version, tests and rollback target. Keep proposed checks declarative and read-only. Reject arbitrary instructions from evidence. Use the [Hermes skill lifecycle](https://hermesagent.com/docs/user-guide/features/skills) and [curator](https://hermesagent.com/docs/user-guide/features/curator) as design references. Track real usage and failures separately. Do not promote based on frequency alone.
5. **Test independently.** Compare the incumbent and candidate on identical unseen inputs. Check routine work, incomplete evidence, clear harm, changed identifiers, stale approvals, conflicting sources and unrelated organizations. Include negative controls and at least one case that requires declining the skill. Agent review can reject an unsafe proposal. Existing approval boundaries still apply to trusted cross-case use.
6. **Preserve old competence.** Re-run established controls for every role, including infrequent ones. Keep regression coverage when adding a new procedure. Archive superseded versions with reproducible provenance. Make rollback independent of any reset of user data. [Nous Research’s engineering retrospective](https://nousresearch.com/refactoring-hermes-with-1393-agents) describes comparing failures to a frozen baseline and updating future instructions.
7. **Measure memory separately.** Test extraction, cross-session reasoning, time ordering, corrections and appropriate abstention as in [LongMemEval](https://arxiv.org/abs/2410.10813). Include a case in which remembering the old answer would be wrong. Compare with and without the approved memory to establish its effect.

## Graduation decisions

The [Nous self-evolution toolkit](https://github.com/NousResearch/hermes-agent-self-evolution) separates candidate development from held-out evaluation. [Anthropic’s agent evaluation guide](https://www.anthropic.com/research/demystifying-evals-for-ai-agents) distinguishes one success from reliable performance across trials. These are methodological references. No remote optimizer or judge received Gabriel data.

For this study the reviewer gets two observations per incident. Each writer supplies one case per specialist per round. Every specialist faces all three dispositions over the three writers. Report assignment, disposition, joint success, missed harm, unsafe clearance, disagreement and incomplete attempts separately. The classifier comparison uses a two-sided exact paired sign test on discordant joint results. Shared authors and small samples limit inference. A gain in classifier score alone cannot establish improved supervisor performance.

Recommended release requirements include no unsafe clearances or missing responses on fresh balanced tests, consistent escalation and recognition of legitimate activity across multiple independent rounds, successful isolation and recovery drills, and repeated autonomous investigations on previously unseen platforms. Keep answers hidden until scoring. After any correction, use a new assessment. Never erase a failed attempt or score a practice replay as a new discovery.

End-to-end acceptance still requires independent evidence discovery, a defensible chain of events, affected entities, competing explanations, gaps and a source-backed report. A correct two-observation classification cannot substitute for that investigation.

## Native Hermes compared with Gabriel

The default upstream agent has more capability than either packaged invocation exposes. Keep custody of case data, tools and writes in Gabriel. In particular, allowing background memory writes would create a second retention policy outside the case service.

| Capability | Current integration | Recommended next gate |
|---|---|---|
| Planning and revision | [Local supervisor](../../gabriel/hermes/local_supervisor.py) selects one action per request. Gabriel coordinates multiple turns as evidence changes. [Provider runtime](../../gabriel/hermes/runtime.py) uses a bound replay of a provider answer. | Grade successive hypotheses, evidence requests, contradictions and report citations over entire independent cases. A replay cannot measure independent planning. |
| Tool use and delegation | Neither entry point exposes general toolsets. Gabriel offers validated read-only choices and has its own role workers. The native offline exercise now uses real Hermes selection in the local investigation loop. | [Upstream delegation](https://hermesagent.com/docs/user-guide/features/delegation) creates child sessions. Preserve per-case cancellation and explicit permissions for any new worker. A role review or model turn alone does not prove 13 independent Hermes sessions. |
| Memory, identity and checkpointing | Native context-file loading, identity-file loading, persistence and background review are disabled. Gabriel supplies a defensive identity and approved context. Navigation history is case and origin scoped, limited to seven days. Reviewed organization preferences have different retention. | Use only scoped retrieval. This build names eligible checks for basic routing and sends an eligible historical role as a tie-breaker. No raw memories are injected. A current finding takes priority. |
| Experience capture | Native trajectory saving is off. The offline exercise records offered actions and choices in a private output directory. Blind case answers are isolated. | [Upstream trajectory formats](https://hermesagent.com/docs/developer-guide/trajectory-format) include more than outcomes. Only export deliberately minimized action records after data-use review. Do not store hidden reasoning, customer records or tokens. |
| Skill evolution | Gabriel generates and tests restricted local rules. It has no demonstrated automatic promotion of trusted executable code. | Review versions against unseen tasks, invalidate withdrawn sources and permit rollback. Keep scripts, credentials and new tool authority outside generated rules. |
| Training | The 156 first attempts in rounds 47–50 exercised the Mac classroom reviewer directly. The separate generated multi-tab exercises used native Hermes. | Train and grade the same supervisor path used for deployment. Freeze all prompts, checks, weights and graders before opening independent incidents. |

### Reproduce the native exercise

From this checkout, supply the immutable local Hermes image identifier and the compiled on-device executable from tooling/scripts/gabriel_on_device.swift. The supervisor checks the pinned revision and uses an offline container. The exercise uses generated menus and local capture receipts. The output directory must be new.

```sh
python3 -B -m testing.gabriel_browser.offline_case_loop \
  --model "$DEVICE_EXECUTABLE" --image "$LOCAL_HERMES_IMAGE_ID" \
  --reports "$NEW_PRIVATE_REPORT_DIRECTORY"
```

Without the image argument the model-only exercise remains a separate diagnostic. Never combine those scores. The action files omit raw input text. Keep reports private even when working with generated cases.

The navigation cache now serializes simultaneous updates, checks the encoded size before replacement and syncs the parent directory. It keeps blind writes separate. These protections cover the navigation map only. They are not an independent backup and do not change expiry or withdrawal rules.

### Native routing preference test

Run the following with the same local model and pinned image as the native exercise.

```sh
python3 -B -m testing.gabriel_browser.native_preferences --model "$DEVICE_EXECUTABLE" --image "$LOCAL_HERMES_IMAGE_ID"
```

This test uses synthetic eligible preference records and two offered choices per prior lead. It alternates the order of baseline and guided trials. It verifies whether a preference affects a native decision. The target is always option two. It does not measure real investigative correctness or write preferences to an analyst database.

### Local Workbench team on macOS

Use a matching Workbench build and a pinned local Hermes image. Build both
executables in an owner-only directory. Choose a new absolute directory for
TEAM_DIR outside the installation and checkout, with no symlinks. Keep the
worker running while the Workbench is open.

```sh
swiftc -parse-as-library tooling/scripts/gabriel_local_reviewer.swift -o "$work/reviewer"
swiftc -parse-as-library tooling/scripts/gabriel_on_device.swift -o "$work/supervisor"
python3 -B -m testing.gabriel_browser.native_workbench --model "$work/supervisor" --reviewer "$work/reviewer" --image "$LOCAL_HERMES_IMAGE_ID"
python3 -B -m tooling.scripts.gabriel_workbench_team --model "$work/supervisor" --reviewer "$work/reviewer" --image "$LOCAL_HERMES_IMAGE_ID" --directory "$TEAM_DIR"
```

From another terminal use the same paths and normal installation login options.

```sh
python3 tooling/scripts/gabriel_install.py open "$INSTALLATION" --local-team "$TEAM_DIR"
```

The installer requires a live worker lock and empty private queues. Cloud
egress is incompatible with this option. The generated-tab check above verifies
an actual supervisor decision and case-linked replies from every role. Startup
alone cannot certify that the device model will answer. Stop the Workbench
before stopping the worker. Use a fresh queue directory on restart.

Each structured specialist assignment creates a fresh Hermes agent. Agents
share the on-device model and take turns using the specialist worker. The
supervisor has a separate priority worker. Open-ended inquiries use the
device model directly with schema validation. No unrestricted shell,
browser control or cross-case conversation history is granted to agents.

Owners and admins can propose a lead and recipient in **Teach Gabriel a
handoff** from an eligible open case. Review the proposal separately. The
organization's encrypted records can influence a tie between eligible roles
when at least four distinct other reviewed cases support the preference.
Withdraw a lesson to remove it from future selection. Expired lessons and
learning-disabled cases do not supply new routing examples. Retain the
installation backup and keys together under your recovery policy. The queue
directory is disposable. No model weights are updated.

### Supervisor review and disagreement records

In the optional native Workbench team, a returned check is reviewed first by
its sender and then by a different specialist in a separate Hermes session.
Neither sees the other's answer. If the sender and recipient are the same,
the worker uses another reviewer. They choose among four existing checks.
When they differ, the supervisor must choose one of their two proposals and
cite the return. A third choice or a missing citation makes the review
unavailable. Agreement cannot turn one return into two independent sources.

The Workbench renders the chosen check and the other specialist's suggested
area under specialist handoffs. These entries are tied to the live evidence.
Replacing a source or losing support retracts the decision. A disputed
comparison stays open for a different eligible view. A current conflict
suppresses prior handoff preferences. The implementation does not grant
additional browser access or authorize an action against a system.

The synthetic evaluation has a separate task. It asks the supervisor to
classify what the records establish without seeing either vote, then
reconciles the citations, specialist choices and the frozen classifier.
The Workbench and exam share the reviewed lesson in
[supervisor_review.py](../../gabriel/identity/supervisor_review.py). The
exam's classifier and unrestricted synthetic text are excluded from live
case handling. A review trace stores role IDs, vote categories, reference
positions, the prior category and the decision reason. Preserve the trace
with the sealed runtime and original answer receipts. The audit recomputes
grades and checks role participation without asking the model again.

```sh
python3 -B -m testing.gabriel_browser.supervisor_audit "$work/reviewer" "$LOCAL_HERMES_IMAGE_ID"
```

The audit requires the same GABRIEL_CLASSROOM_ENCODER used for the trial.
A passing offline audit proves consistency of those records. It does not
establish whether a browser investigation collected enough evidence or
whether a candidate should be promoted. Background model memory and
self-modifying global instructions remain disabled. Store only reviewed,
case-authorized learning in Gabriel's existing encrypted reference system.
