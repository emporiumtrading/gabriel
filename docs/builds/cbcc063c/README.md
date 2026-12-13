# Gabriel build review · 13 December 2026

[PR #192](https://github.com/emporiumtrading/gabriel/pull/192) contains the [reviewed code at cbcc063c](https://github.com/emporiumtrading/gabriel/commit/cbcc063c7eee8cae8d47b9917f3c958f48f4a4ab). The build checks ran against [merge preview 31bdb592](https://github.com/emporiumtrading/gabriel/commit/31bdb5927d7dfb49ac20c7bb1468b9f5ae671800). This directory preserves the review files separately so the original build can be identified exactly.

## Files

- [User guide and audit (PDF)](Gabriel-Review-cbcc063c.pdf) covers installation, the investigation workflow, 13 specialist views, and the requirement register.
- [Verification record (JSON)](Gabriel-Review-cbcc063c.json) includes links to all 16 workflows and 20 artifacts. The verification flag records agreement between the source, GitHub job logs and artifact metadata.
- [Chrome and Brave extension 0.4.0 (ZIP)](gabriel-browser-0.4.0.zip) contains the nine files from the reviewed extension directory. Follow the [browser setup guide](../../readmes/README.GABRIEL_BROWSER_CLIENT.md) and use a dedicated profile. This is a local test package.
- [SHA-256 checksums](SHA256SUMS) identify these three files. Run `sha256sum -c SHA256SUMS` in this directory on Linux.

The [ARM64](https://github.com/emporiumtrading/gabriel/actions/runs/49168253926/artifacts/16700915535) and [AMD64](https://github.com/emporiumtrading/gabriel/actions/runs/49168253832/artifacts/16700317216) candidate images are stored in GitHub Actions. GitHub lists 27 December 2026 as their expiration date. Repository access is required.

## What passed and what remains

All 16 workflows passed. The optional live provider probe was skipped. The build and traceability work is complete for this revision. Full product delivery remains open.

The [implementation map](../../readmes/GABRIEL_IMPLEMENTATION_REVIEW.md) covers 68 overlapping requirement references. The 55 local entries include partial implementations and enforced safety restrictions. Nine entries have limited coverage and four concern a separately authorized external response phase. None of these counts is a count of independent acceptances.

The [detailed status register](../../readmes/GABRIEL_REQUIREMENT_STATUS.md) still identifies engineering work on timed escalation, automatic urgency and notifications, broader correlation, recovery after browser interruptions, and larger-scale restore. The production console registry remains empty. Real identity and console authorization, independent model and security qualification, operational drills and release sign-off require separate evidence. Native Mac user testing is excluded from the local build gate.
