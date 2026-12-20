# Verifying review evidence offline

The [verifier](../../gabriel/identity/review_provenance.py) reads evidence without network access. It checks an externally pinned policy and detached Ed25519 signatures. A successful check identifies the keys that signed a particular set of artifacts. The organization still has to establish who controls those keys, whether the underlying claims are true, and whether a release should proceed. The verifier cannot change the running installation, admit a model, enable a console or approve a response.

## Before review

An independent trust administrator supplies a public policy and its SHA-256 over a separate trusted channel. A policy found alongside a submission cannot establish that submission's trust. A replacement, revocation or rollback must use the currently trusted policy digest. Keep all private keys outside the container and the evidence folder. No keys or sign-offs are supplied with Gabriel.

Policy fields are exact. Use a single JSON object.

| Field | Value |
| --- | --- |
| `purpose` | `gabriel-offline-review-v1` |
| `kind` | `archive`, `model`, `console` or `release` |
| `source_sha` | 40 lowercase hexadecimal characters for the checked source. For pull request builds use the merge preview from the job. |
| `runtime_sha256` | 64 lowercase hexadecimal characters for the core image ID, excluding the prefix |
| `subject_sha256` | Canonical SHA-256 of the archive inventory, configuration, console packet or candidate manifest for this review |
| `valid_from`, `expires_at` | UTC timestamps such as `2026-12-13T12:00:00Z`. Expiry is exclusive. |
| `signers` | An object keyed by the roles below. Every value has `id` and `public_key`. Use the raw 32-byte Ed25519 public key as lowercase hexadecimal. Both IDs and keys must be distinct. |

Canonical JSON uses UTF-8, sorted object keys, no extra spaces, no ASCII escaping of non-ASCII text and no nonfinite numbers. Use [the evaluator's digest function](../../gabriel/identity/model_evaluation.py) for JSON objects. Binary files and files named by digest use the SHA-256 of their exact bytes.

## Required evidence

| Kind | Signing roles | Files in the evidence directory |
| --- | --- | --- |
| Model | `custodian`, `provider`, `reviewer` | `corpus.json`, `configuration.json`, `runs.json` and the completed review array in `reviews.json`. Every held-out result must come from a live provider. The evaluator must pass with no open follow-ups. The reviewer ID must match every review. |
| Console | `owner`, `reviewer` | A [versioned packet](../../gabriel/identity/console_compatibility.py) in `console.json` and the actual fixture, rollback and test records, each named by its digest without an extension. Signer IDs must equal the corresponding reference digests in the packet. |
| Archive | `custodian`, `reviewer` | Use the digest from `archive-inventory` as the policy subject for a closed directory of 1–4,096 reports. Keep all signing material and inventory outputs outside that directory. |
| Release | `builder`, `reviewer` | The exported `manifest.json`, `images.tar.gz` and its four strict component reports. Include `image-id.txt`, `source-sha.txt`, `summary.json` and `sbom.json` from the scan of that exact core image, plus a reviewed `rollback.json`. Repeat for each architecture. |

A release review checks the core image identity and architecture, pinned Python dependencies in the SBOM, upgrade and rollback assertions, and measured recovery and snapshot age against positive limits. Generate rollback.json using the [recovery drill](GABRIEL_PHASE_D.md) with positive recovery, snapshot age and recovery point limits. Reviewers must assess those limits and inspect the actual drill and scan evidence. It is unsafe to substitute results from a rebuild of the same source if the image ID differs.

### Check the four component reports

Use the original schema 1 JSON outputs from the strict isolated test runner. The development viewer, release dashboard, exporter and offline verifier use the [same validator](../../gabriel/identity/component_report.py). A pass requires nonempty, unique file records with successful exits, no evidence errors and at least one passing test per file. No failed, errored or skipped tests are allowed. Counts must reconcile within each file and across the entire report. A failed coverage check also invalidates a pass.

A summary alone cannot qualify, even when its digest matches the manifest. If evidence is missing or inconsistent, rerun the affected gate and export again. The development viewer may display an explicitly failed run for diagnosis. Release tools reject it.

### Independently verify the release inventory

For releases, supply the original unmodified `implementation-review.json` next to the `evidence` directory. An independent reviewer runs the following in a trusted checkout using the full reviewed commit ID. Use a new private output path outside the checkout.

```bash
python3 tooling/scripts/gabriel_release_review.py --ref "$COMMIT" > "$INDEPENDENT_REPORT"
REVIEW_PIN=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$INDEPENDENT_REPORT")
```

Never derive the trusted pin from the submitted packet. Distribute it independently with the trusted commit ID. The verifier checks the complete report bytes, the 46 Gabriel and 22 workbench records, their references, file dispositions and counts, the committed lock identity and runtime package versions. Both release signers bind the source, inventory, requirements and complete review digests alongside the existing manifest, scan, dependency and rollback digests. Previous release signatures need fresh review. Non-release evidence does not require this pin.

## Produce and verify messages

Mount a private directory containing `policy.json`, a subdirectory named `evidence` and, after signing, `signatures.json`. Set `GABRIEL_IMAGE` to the exact local image ID, `REVIEW_DIR` to the absolute directory and `TRUSTED_DIGEST` to the independently obtained canonical policy digest. Use the image that contains the reviewed verifier.

```bash
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,src=$REVIEW_DIR,dst=/review,readonly" --entrypoint python "$GABRIEL_IMAGE" \
  -m gabriel.identity.review_provenance messages /review/evidence --policy /review/policy.json \
  --trusted-review-sha256 "${REVIEW_PIN:-}" --trusted-policy-sha256 "$TRUSTED_DIGEST"
```

Each signer independently checks the source, policy and evidence and signs the **decoded bytes** of their own `messages_hex` entry. Save the detached signatures in a JSON object keyed by role, each signature as 128 lowercase hexadecimal characters. Never put a signing key into this file.

```bash
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,src=$REVIEW_DIR,dst=/review,readonly" --entrypoint python "$GABRIEL_IMAGE" \
  -m gabriel.identity.review_provenance verify /review/evidence --policy /review/policy.json \
  --trusted-review-sha256 "${REVIEW_PIN:-}" --trusted-policy-sha256 "$TRUSTED_DIGEST" --signatures /review/signatures.json
```

An invalid submission exits with status 2 without echoing sensitive inputs. Only a completed verification reports `signatures_verified` as true. The output keeps human acceptance pending and production admission false. Entries made with temporary fixture keys are engineering checks only.

## Recheck a changed console

Add `--observed-console /private/current-console.json` to the console `verify` command. Supply a complete current compatibility packet using the same schema. Gabriel first verifies the trusted policy, the owner and reviewer signatures and the baseline evidence. It then rejects a malformed, older or future-dated observation. A difference in any field other than the observation time lists the affected fields and returns exit code 3. Stop the affected integration and retest before seeking a new review. Exit code 2 means verification failed. An unchanged comparison still requires manual approval. The observed packet is a claim and gains no authority from the baseline signatures.
