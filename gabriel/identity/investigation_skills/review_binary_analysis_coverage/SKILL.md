# Binary analysis coverage gap review

Review only case-bound typed assertions describing reported binary-analysis
stages and limitations.

## Inputs

A `binary_analysis_coverage` fact carries an artifact digest, a bounded
analysis-stage enum, a reported stage state, a tool-run digest, and a bounded
limitation enum. The artifact and tool-run digests are opaque references and
are never returned in evaluator output or model-facing facts. Each fact also
uses the standard case, evidence, entity-alias, and event-time envelope.

## Output

The evaluator groups reports by supplied entity, artifact digest, and stage.
It preserves conflicting, unknown, partial, missing, limited, and reported
complete assertions as distinct review states. A reported complete stage is
explicitly unverified and requires analyst review.

## Limits

The evaluator does not read or execute binary bytes, verify tool identity,
attest analysis coverage, authenticate source provenance, or infer that an
unreported stage was performed. It cannot execute commands or authorize an
external action.
