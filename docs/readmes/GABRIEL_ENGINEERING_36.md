# Gabriel engineering plan and verification record

This register tracks the 36 follow-up engineering tasks from the review of master at `2b38e1c`. The branch is `dev/gabriel-engineering-36`. The [68 product requirements](GABRIEL_IMPLEMENTATION_REVIEW.md) remain separate. A generated test proves only the stated behavior. No result here grants production access, signs a release, enables an external action or substitutes for independent evaluation.

| ID | Engineering outcome | Verification target |
|---|---|---|
| 1 | Repair static build-input review | Reconcile the committed inventory for all three Dockerfiles |
| 2 | Regression coverage for Docker inputs | Accept the two reviewed script locations and reject unexpected paths, modes, stages and instructions |
| 3 | Master CI | Run runtime, identity, ARM64, image security and browser checks for relevant changes |
| 4 | Scheduled reporting identity | Expiry, revocation, tenant, role and scope checks without a persistent user session |
| 5 | Batched evidence rotation | Traverse more than 4,096 records and retain hold and custody checks |
| 6 | Verifiable report archives | Detect modification, missing files and untrusted signatures |
| 7 | Full invoice reconciliation | Compare both directions over a bounded period, including duplicate and unknown charges |
| 8 | Historical key dependencies | Identify backup dependencies before retirement, keep deletion unauthorized |
| 9 | Sleep, network loss and wake | Keep prior consent invalid after interruption |
| 10 | Windows extension execution | Load the package in a native temporary profile and restart |
| 11 | Workbench accessibility | Check names, keyboard flow and layout across screens |
| 12 | Concurrent browser sessions | Verify isolation and selective revocation |
| 13 | Layout change detection | Detect material change and require renewed review |
| 14 | Simulated console library | Exercise generated variants, including unknown layouts |
| 15 | Interrupted investigation guidance | Provide safe, explicit recovery steps |
| 16 | Browser performance | Measure rendering and interactions |
| 17 | Catalog behavior | Positive and negative evidence for each of 260 skills |
| 18 | Accuracy metrics | Precision, recall and false positives on labelled samples |
| 19 | Disagreements | Trace conflicting inputs and reconcile without granting authority |
| 20 | Citation validation | Flag unsupported and misreferenced claims |
| 21 | Regression comparison | Compare model and configuration versions |
| 22 | Provider failures | Simulate outage, throttling and fallback without external calls |
| 23 | Replay | Reproduce historical decisions deterministically |
| 24 | Quality dashboard | Summarize metrics, evidence quality and gaps |
| 25 | Managed identity recovery | Exercise generated recovery and denial paths |
| 26 | Organization settings | Track configuration and policy changes by version |
| 27 | Disposition review | Reconcile retention, holds and external copies |
| 28 | Multi-tenant load | Sustain concurrent isolated workloads |
| 29 | Resource monitoring | Track database, disk and process resources |
| 30 | Alerts | Surface local health failures and recovery |
| 31 | Large recovery | Verify restored data and identity at scale |
| 32 | Recovery objectives | Enforce configured RTO and RPO limits in rehearsals |
| 33 | Release compatibility | Exercise upgrade and rollback across images |
| 34 | Installation repair | Diagnose common faults and give guided steps |
| 35 | Readiness dashboard | Distinguish passed, failed, stale and missing evidence |
| 36 | Release verification | Bind source, dependency inventory, image and release artifacts |
