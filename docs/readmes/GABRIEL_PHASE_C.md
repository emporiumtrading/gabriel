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
| 19 | Group conflicting assertions on the same entity, time, fact type and qualifiers. Surface affected role names and fact positions. | Covers integrity and custody, response checks, recovery results and coverage state. Unknown values do not overrule observations. Contradictions require reconciliation by an analyst. |
| 20 | Validate references and source digests. Match saved specialist statements and cited sets against deterministic rules. Compare model claims with cited text and digest-bound adjudications. | A nonliteral model claim needs review. A matching quote alone cannot prove source truth. |
| 21 | Compare two saved model configurations on the same complete held-out partition. | Validate each configuration and run binding, show decision changes, new and resolved evaluation issues, costs and metrics. |
| 22 | `test_model_worker_integration.py` simulates HTTP 429, HTTP 503 and unresolved transport at the provider boundary. | The request forbids provider fallback. A fresh worker cannot resend a claimed reservation and budget remains held for reconciliation. No live inference. |
| 23 | Recompute all 13 local specialist results and compare digests with a saved report. | Mismatched packet hashes or incomplete prior role sets are rejected. The input is a saved typed packet, not a database restore. |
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
