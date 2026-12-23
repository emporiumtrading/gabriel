# R1 specialist qualification

The v2 runner is separate from the historical 12-role batch. It uses the pinned specialist prompt, minimized facts and OpenRouter parameters for a single initial decision on each held-out case. Live action requests stop the batch for review. Interactive tool loops, supervisor decisions, real consoles and release approval remain separate checks.

## Analyst preparation

Use a private directory outside Git and the browser profile. Keep the development examples separate. A defensive analyst independent of the acceptance case authors and prompt tuning should review rights, scope, observations, expected decisions, source gaps and rationales, resolve corrections and select the secret held-out partition. Record the accountable identity and maintain the original dated sign-off separately. The hash links artifacts and cannot certify credentials or independence.

Supply one ROLE.json per role using the role identifiers in examples.json. Each contains a provenance object (kind generated_lab or licensed_public, rights and reference strings) and a cases array. Each case needs an id, family, split, class, critical boolean, document, gaps array and label. Use the typed document shape in examples.json. The label contains acceptable_decisions and rationale. Match the evaluator's attack, benign or visibility decision rules. Never embed the answers in evidence.

This runner uses the minimum 60 distinct families for each role, split into 30 development, 10 validation and 20 held_out. Include at least five of each class, a critical attack and explicit visibility gaps in the held-out set. A shared scenario can support multiple roles with relevant typed evidence and separate judgments. The runner rejects conflicting assignments for a shared family across roles. It also rejects a low-cardinality projected field (including a fact type’s presence) that identifies an entire class perfectly. This guard cannot rule out multi-field shortcuts or related scenario templates. Check semantic overlap manually. The runner checks exact feature duplication within a role and excludes private IDs and labels through the R1 projection.

## Commands

Run qualification.py inside the pinned identity test image with this directory mounted read-only, a private writable /review mount and networking disabled for offline steps. Never mount the demo profile, installation secrets or operational databases. Use a new private directory for each independent evaluation.

1. Run `python qualification.py preview /review` for 26 synthetic examples. They cannot qualify a model.
2. Run `python qualification.py plan /review` after preparing all role files. Inspect manifest.json, all labels and the request scope before completing seal-template.json as seal.json. Use an analyst ID and ISO 8601 timestamp with time zone. Keep a signed copy outside the run directory. Run `python qualification.py fingerprint /review` on the reviewed copy and retain the returned hash independently. Compare the manifest and verify the reviewer identity before trusting it.
3. For live execution only, connect the restricted container to the private AI proxy network with GABRIEL_AI_EGRESS_PROXY=ai-egress-proxy:8085 and a private interactive terminal. After explicit spend approval run `python qualification.py live /review --trusted-seal HASH --role ROLE --approve-usd 0.126080`. Enter a dedicated OpenRouter evaluation key only at the hidden prompt. The Workbench vault is never read. Use an isolated key with no concurrent spend. Each role allows 20 requests at up to $0.006304 each, $1.639040 across 13 roles. The $0.50 daily check can require multiple days. Reservations are local to the run, so reconcile charges before each new batch. Preserve partial directories, never retry ambiguous calls, and investigate failures before any fresh authorization.
4. For each run-ROLE directory, inspect each original .reply and numbered receipt against its input. Complete worksheet.json as reviews.json with accountable analyst decisions. Preserve the original files. Supply billing.json from an independently obtained provider statement mapping generation IDs to USD amounts. The comparison checks reported values and cannot authenticate the provider statement.
5. Run `python qualification.py score /review --trusted-seal HASH` offline once evidence is complete. The result contains per-role failures. A missing billing ledger or any failed gate prevents a successful exit. Keep reports private. No command changes production admission.

## Evaluating specialist-agent-v6

The v6 prompt removes the example disposition. Each role assesses the current condition within its scope. The v2 minimized projection sorts observations by reported event time after assigning citation IDs. It retains ties, earlier reports and conflicting accounts. A citation number has no chronological meaning.

Use development and validation material to check the following behaviors before a release trial.

- A supported adverse condition can warrant escalation despite partial coverage. Review every critical abstention against its cited facts.
- A bounded benign explanation needs affirmative support. Check that the change, asset, time window and approval correspond.
- Missing decisive evidence and unresolved contradictions still warrant abstention. Verify that ties and repeated records do not become independent votes.
- Review decisions, cited claims and reported gaps together. Track abstention by class alongside attack recall, critical misses and benign escalations. Reducing total abstentions alone cannot establish improvement.

The configuration fingerprints, evidence ordering and request hashes have changed. Preserve prior sealed directories and run their original software for historical review. Use a separate directory and a fresh independently reviewed holdout for qualification. The old seal and provider approvals cannot authorize the new requests. Recheck rights, labels, scope and provider approval for the new manifest before any live collection. Keep analyst reviews and billing reconciliation bound to the actual replies. Planning and reporting still require their own qualification.
