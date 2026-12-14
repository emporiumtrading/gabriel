# Gabriel build review · 13 December 2026

[PR #192](https://github.com/emporiumtrading/gabriel/pull/192) contains the [reviewed revision 1c03763f](https://github.com/emporiumtrading/gabriel/commit/1c03763f50260a84550e78f04b840ef9906fe0ea). The GitHub Actions jobs ran on [merge preview e63095a3](https://github.com/emporiumtrading/gabriel/commit/e63095a314b831028c4fc89d071f1c560749c0f4) with base [a3bd4edc](https://github.com/emporiumtrading/gabriel/commit/a3bd4edc8d55e523edf23a4a5b0fe91f86906bd2). This directory preserves the review separately from the tested build.

## Start here

- [Setup, everyday workflows and requirement register (PDF)](Gabriel-Review-1c03763f.pdf) covers the local installation, connecting a tab, all 13 specialist views, human decisions and remaining qualification work.
- [Verification record (JSON)](Gabriel-Review-1c03763f.json) links all 68 requirement references, 16 workflows and 20 artifacts. The artifact checks compare GitHub’s metadata with the upload and checkout logs. The image archives were not downloaded again.
- [Chrome and Brave extension 0.4.1 (ZIP)](gabriel-browser-0.4.1.zip) contains the nine reviewed files. Follow the [browser setup guide](../../readmes/README.GABRIEL_BROWSER_CLIENT.md) in a dedicated profile with generated data. Stop older pairings before replacing the extension.
- [SHA-256 checksums](SHA256SUMS) identify these three files. Run `sha256sum -c SHA256SUMS` in this directory on Linux.

The [ARM64](https://github.com/emporiumtrading/gabriel/actions/runs/49177055852/artifacts/16703689723) and [AMD64](https://github.com/emporiumtrading/gabriel/actions/runs/49177055779/artifacts/16704516497) Linux image archives are stored in GitHub Actions. Access requires repository permission. Both archives expire on 27 December 2026 in Chicago time. See the JSON record for exact UTC times. The [installation guide](../../readmes/GABRIEL_TEST_INSTALLATION.md) covers the local test environment and recovery.

## What passed

All 16 workflows passed, with the optional live provider probe skipped. Vercel also reported success. Each architecture passed 1,859 database checks, 148 overlapping focused checks, 49 runtime checks and 21 foundation checks. The jobs exported the tested images, checked recovery after restart and restored a fresh project. The schema upgrade went from 28 to 62. The separate larger recovery exercise checked all 4,097 generated files and their permissions across 134,250,496 expanded bytes.

The [updated guide](../../readmes/GABRIEL_REQUIREMENT_STATUS.md) explains local reminders, overdue handoffs, cross-case timelines, interruption recovery and retention settings. Reminders refresh while an eligible view is visible. A reminder cannot change a decision or assign its authority. Search filters operate on approved snapshots. Generated console labs are isolated from production.

## What remains outside the verified build

The [implementation map](../../readmes/GABRIEL_IMPLEMENTATION_REVIEW.md) records 55 references with local behavior or enforced safeguards, 9 with limited coverage and 4 deferred to a separately authorized response phase. The PRDs overlap. These figures describe scope and do not count independent approvals.

Real sign-in and MFA, Windows browser qualification, real console versions and permissions, model and skill quality, outside copies, staffed escalation, load and rollback drills, security review and release sign-off still need evidence. Native Mac user acceptance is separate. No production rollout, real console adapter, live model approval or external response was authorized by this build.
