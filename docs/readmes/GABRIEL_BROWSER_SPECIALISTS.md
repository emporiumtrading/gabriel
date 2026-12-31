# Browser captures to specialist reviews

Requirement scope: GAB-007, GAB-022, GAB-025, GAB-027 and GAB-028. Component acceptance is pending exact-source Docker CI. Real-console compatibility and specialist quality remain unqualified.

With extension 0.4.1, an approved generated-console-v1 capture can pass through attack-pattern review and the specialists-review gateway operation. Tour consent covers only the listed sections, minimized visible sharing and local reviews. A completed suite records 13 source-linked results, one per registered role, and one append-only receipt. A role can abstain when the evidence is insufficient. The popup reports the review and abstention counts. The case specialist history shows each result.

## Projection and evidence

The server verifies the frozen browser source snapshot, actual encrypted source bytes and custody, then projects security-events-v1 into an encrypted specialist-facts-v1 artifact. Native source/event identities are deduplicated before aggregation. Forwarded copies do not increase authentication counts. A canonical original evidence ID is selected deterministically, and all source artifacts remain referenced by integrity facts. Actor keys and asset keys remain distinct; counts are grouped by source evidence, category, outcome, actor and asset. A group's timestamp is its latest supplied event time, not a reconstructed complete interval.

Authentication successes/failures map to activity and identity facts. Remote execution and file operations map to the corresponding activity category. Page-reported approval always projects to unknown authorization. Byte integrity is recorded independently of unverified source truth and unknown external custody. Reported missing sources or unsupported event kinds produce an explicit interpretation gap. No cloud finding, vulnerability, intelligence attribution, detection-test label, recovery result or response readiness is invented. Roles without relevant facts abstain. Excessive facts are rejected rather than truncated.

The facts artifact, raw sources and result packets retain distinct IDs/digests. Entity identifiers stay in encrypted evidence; suite metadata contains result references and counts. Confidence remains unqualified, coverage partial, attacker status unknown, and external authority false. A local specialist assessment does not turn a suspected pattern into a confirmed incident or a no-match into a benign verdict.

## Transactions, cancellation and recovery

The private gateway uses the existing exact extension origin, bearer pairing, original human session, case/task, account/document, sharing approval, generated adapter grant and lease checks. Prepared capture or navigation outcomes block review. There is no public provider credential or new network dispatch.

Facts are acquired idempotently under an observation/version-derived ingestion ID. The server commits all 13 specialist results and the suite receipt in one bounded local database transaction. Saved per-role request IDs and result digests bind replay. An audit or receipt failure rolls back the entire suite; an already acquired encrypted facts artifact may remain for inspection. Retry reuses it. Actual source bytes and current authority are checked again on replay. The 128-specialist-run case quota rejects a new suite before partial publication. A ten-second wall-clock budget is checked between local operations and before publication; it cannot interrupt an individual in-progress filesystem or database call.

Stop is terminal for the delegated browser session. A Stop already applied before the suite writer prevents new specialist results. The short suite transaction holds the organization lock; an in-progress local transaction can finish before a concurrent Stop is recorded. The gateway also serializes its requests. This protocol must not wrap long model calls or external effects. A client timeout or worker suspension reports an unconfirmed outcome and never authorizes automatic replay, recapture or new navigation.

Schema 26 adds the append-only suite receipt and extension-version compatibility while retaining 0.1.0 and 0.2.0 leases. Tests must cover deterministic projection/deduplication, unsupported facts and limits, real encrypted source linkage, concurrency, all-or-nothing audit failures, Stop/logout, corrupted sources/receipts, quota and atomic migration, physical restart/fresh restore, and the actual packaged Chrome/Brave journey.

## Production boundary

The production adapter registry remains empty and model routes remain unadmitted. This increment runs generated-console local rules; it does not provide real firewall-console coverage, continuous monitoring, qualified AI agents or a production installation. Customer-owned OpenRouter/NVIDIA key isolation and spending gates remain separate. No provider calls or charges are required for these local reviews. Remaining PRD work is tracked in the requirement register and production checkpoint.
