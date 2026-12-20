# Phase C · Specialist regression and evidence quality

The offline runner uses the identity **test** image. It performs no provider or console requests. Its reports do not authorize a model, release, or external action.

## Reproduce the dashboard

Run from the repository root with a new private output directory outside the checkout. Set `RESULTS` to its absolute path first. Use a Docker host with POSIX bind mounts.

```sh
umask 077
mkdir -m 700 "$RESULTS"
docker build --target test -f gabriel/identity/Dockerfile -t gabriel-specialist-checks .
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$RESULTS:/results" --entrypoint python gabriel-specialist-checks \
  -m testing.gabriel_identity.specialist_benchmark /results/first
```

Open `first/index.html` locally. `first/report.json` records the scenario set digest, individual input and output digests, paired results, and metrics. Runs use a new directory to avoid replacing previous evidence. A failed expected outcome returns a nonzero exit. Optional comparison and replay flags require review even if all 520 skill outcomes pass.

| Item | Engineering check | Scope |
| --- | --- | --- |
| 17 | `skill_scenarios.jsonl` supplies one typed example and one counterfactual per skill. The inventory must exactly match all 260 catalog implementations. | Each example checks a named output measure, packet immutability, review requirement, and no external authority. |
| 18 | Aggregate and per-role precision, recall, false-positive rate and confusion counts | A positive means the measured output matched its fixed target. A control must also equal its own expected result. Undefined ratios are null. |
| 19 | Group conflicting typed assertions on the same entity, time, fact type and qualifiers. Record signed reviewer decisions against source positions and disagreements across roles. | Includes alert, identity, cloud, detection, activity, exposure, intelligence and artifact verdicts. Unknown values do not overrule observations. Reviewers can defer, retain uncertainty or reopen a finding. |
| 20 | Validate references and source digests. Match saved specialist statements and cited sets against deterministic rules. Compare model claims with cited text and digest-bound adjudications. | A nonliteral model claim needs review. A matching quote alone cannot prove source truth. |
| 21 | Compare two saved model configurations on the same complete held-out partition. | Validate each configuration and run binding, show decision changes, new and resolved evaluation issues, costs and metrics. |
| 22 | `test_model_worker_integration.py` simulates HTTP 429, HTTP 503 and unresolved transport at the provider boundary. | The request forbids provider fallback. A fresh worker cannot resend a claimed reservation and budget remains held for reconciliation. No live inference. |
| 23 | Recompute all 13 local specialist results, compare with a signed historical snapshot and reconstruct reviewer decisions through a selected revision. | Mismatched packet hashes or incomplete prior role sets are rejected. The input is a saved typed packet, not a database restore. |
| 24 | Offline dashboard with role summaries, skill-level finding and control outcomes, and optional evidence and model comparison sections | Static HTML, escaped output, no third-party assets. Treat digests and derived results as private. |

## Scenario provenance

The frozen examples come from the repository's generated catalog test fixtures. They were selected and expanded using local rule outputs to establish regression labels. They are not independent holdouts. Synthetic metadata stands in for verified local source bytes solely in these checks. `$uN` expands to a UUID with numeric value N, and `$dX` repeats hex digit X 64 times. The control triples select a zero-based fact index, field and replacement. A field prefixed with `@` addresses fact metadata. `drop` removes a required record. A dotted measure looks up a specific count whose absence is represented by null.

The initial check produced 260 expected positives and 260 expected controls, with no false positives or missed targets. This tests repeatability and output contracts. It cannot establish malicious activity, real-world accuracy, model quality, or generalization. Keep expected labels fixed during regression investigation.

## Saved-input checks

Mount an approved private input directory with `-v "$INPUTS:/inputs:ro"` before the image name. Append the desired arguments after a fresh output path.

- `--document /inputs/packet.json` accepts a validated `specialist-facts-v1` document. `--previous /inputs/report.json` also checks for changed role digests. Replay uses the first supplied evidence reference as the packet reference for generic alternatives. Different packet reference conventions can flag a difference.
- `--saved-outputs /inputs/roles.json` together with `--document` checks a JSON object mapping role names to saved local `analyze` results. Citation mismatches and unsupported statements are flags. No result is rewritten.
- `--compare /inputs/corpus.json /inputs/baseline.json /inputs/candidate.json` uses the existing `gabriel.identity.model_evaluation` corpus and run contracts. Each bundle contains `configuration`, `runs` and `reviews`. The report uses one-based indexes into sorted held-out case IDs, with zero for corpus-wide issues. No case text or raw model answers are published.

Use the isolated Docker unit gate for `testing/gabriel_identity/test_specialist_benchmark.py`. Run the worker file separately through the disposable identity PostgreSQL integration gate. Neither path requires a live key.

## Signed specialist history and reconciliation

Run `python -m testing.gabriel_identity.specialist_history` in the isolated identity test image above. Each invocation accepts one of the subcommands below. Keep the work directory private. Use separate recorder and reviewer environments with only that actor's key accessible. Never mount a provider credential or a production evidence key. Use absolute container paths and supply new output filenames on every write.

1. Each actor runs `keygen /private/key.json` in their own environment and shares only the printed public key. A policy owner checks the keys independently and prepares a JSON policy with `purpose` equal to `gabriel-specialist-review-policy-v1`, a `recorder` public key string and a `reviewers` array of distinct public key strings. Run `pin /inputs/policy.json`. Distribute the resulting SHA-256 separately through an authenticated channel. Keep the approved historical policy for verification. Start a new history when changing keys or policy.
2. Record an authorized `specialist-facts-v1` packet. The first event binds its exact digest, rules and contract versions, full local role results, conflicting assertion positions, individual contradictions, citation concerns and differences in urgency or assessment. Preserve the original packet separately.
3. Verify the returned head before review. Inspect `history[0].event.payload.issues` in the saved JSON array and examine the original evidence. Each issue has a digest identifier. A decision file has exactly three fields, `issue` (the identifier), `decision` and `rationale` (1–1200 characters, no secrets). Available decisions are `defer`, `retain_uncertainty` and `reopen`. For evidence conflicts, `prefer_source_2` selects the second fact only if position 2 occurs in the recorded conflict. For role disagreements, `prefer_state_urgent_review` is valid only when that state is among the recorded groups. A preference never removes the original observation or grants authority.
4. Append to a new log using the authorized reviewer key and the current independently retained head. Store the new head outside the log before the next review. Serialize updates against this independent record. The offline tool cannot prevent two reviewers from creating separate branches from the same head or establish trust in a head supplied with its own log.

Example subcommand arguments, with `$PIN` and `$HEAD` supplied from the independent record, follow below. Refresh `$HEAD` after both record and append.

```sh
record /inputs/packet.json /inputs/policy.json --policy-sha256 "$PIN" --secret /private/key.json --output /results/v0.json
verify /inputs/packet.json /inputs/policy.json /inputs/v0.json --policy-sha256 "$PIN" --head "$HEAD"
append /inputs/packet.json /inputs/policy.json /inputs/v0.json --policy-sha256 "$PIN" --head "$HEAD" --secret /private/key.json --decision /inputs/choice.json --output /results/v1.json
verify /inputs/packet.json /inputs/policy.json /inputs/v1.json --policy-sha256 "$PIN" --head "$HEAD" --through 0
```

Verification authenticates the entire Ed25519 signature chain, even for a historical view. Revision zero is the recorded packet assessment. Later revisions reconstruct the latest disposition of each reviewed issue through the chosen entry. Omitting `--through` selects the current view. A changed rule version, outcome, issue inventory or contract requires a new snapshot before appending. Verification preserves the old results and reports drift. It does not invoke historical hosted models, authenticate the original observations, verify a trusted wall clock or authorize response actions. Logs contain sensitive derived results and reviewer notes. Bound each log to 512 entries and 8 MiB.

The Docker unit gate in `test_specialist_history.py` covers tampering, rollback, key separation, role and evidence conflicts, invalid alternatives, historical reconstruction, changed rule versions and CLI publication.

### Optional signed model bundle replay

Use `python -m testing.gabriel_identity.model_history` with the same offline test image, approved public key policy, independently retained SHA-256 pins and separate recorder and reviewer keys. This command complements the local rule history. It re-evaluates previously saved decisions without a provider call. It cannot regenerate a hosted model's original inference or establish that the provider actually generated the supplied text.

Keep the exact private evaluation corpus and bundle files alongside the signed record in protected storage. A bundle contains only `configuration`, `runs` and `reviews` under the existing model evaluation contract. The corpus must have a nonempty held-out partition. Every held-out case needs exactly one output and one matching review. The signed record retains canonical digests of all inputs, evaluator version, result digest and original aggregate scores. The recorded provider, model, prompt, parameters, generated decisions, citations, reviewer labels, claim verdicts and rationale are covered by these digests. A separate policy reviewer countersigns the binding after checking the saved artifacts. That signature attests the bundle as a whole and does not independently authenticate each named reviewer.

Use these subcommand arguments in order. Pass the returned record head separately to the reviewer. Keep the final attested head separately for replay. Place each generated file into the next actor's private input mount before continuing.

```sh
record /in/corpus.json /in/v1.json /in/policy.json --policy-sha256 "$PIN" --secret /private/key.json --output /out/v1-record.json
attest /in/corpus.json /in/v1.json /in/policy.json --policy-sha256 "$PIN" --history /in/v1-record.json --head "$RECORDED" --secret /private/key.json --output /out/v1-log.json
replay /in/corpus.json /in/v1.json /in/policy.json --policy-sha256 "$PIN" --history /in/v1-log.json --head "$V1_HEAD"
```

For a second configuration on the same corpus, use `record` with the v2 bundle and `--predecessor "$V1_HEAD"`, then obtain a new `attest` signature. Compare both independently pinned logs with the following subcommand.

```sh
compare /in/corpus.json /in/v2.json /in/policy.json --policy-sha256 "$PIN" --history /in/v2-log.json --head "$V2_HEAD" --previous-bundle /in/v1.json --previous-history /in/v1-log.json --previous-head "$V1_HEAD"
```

A missing or substituted artifact, wrong signer, stale review, unlinked predecessor or head mismatch blocks comparison. An evaluator change produces a replay drift flag and preserves the original score. Comparison refuses to attribute such changes to model configuration. Successful verification conveys no admission or release authority. The isolated unit file `test_model_history.py` covers complete CLI replay, version links, input substitutions, missing decisions, signature separation and evaluator drift.
