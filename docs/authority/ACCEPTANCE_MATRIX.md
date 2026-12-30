# system-runner-public · Current Acceptance Matrix

> Rebaseline：2026-08-19

| Gate | Current Result |
|---|---|
| Infrastructure Role | PASS / Public-safe Runner + Evidence |
| Current Infrastructure Contract | PASS |
| Current Engineering SSOT | PASS |
| Synthetic Fixture in Public Space | ALLOWED |
| Public-safe Evidence | ALLOWED / REQUIRED |
| Private Source Persisted to Public Git | FORBIDDEN |
| Private Source Uploaded as Public Artifact | FORBIDDEN |
| PRIVATE_DATA / Real DB / Production Backup | FORBIDDEN |
| Secret Value in Git / Log / Artifact / Evidence | FORBIDDEN |
| Transient Private Checkout on Hosted Runner | ALLOWED WITH SECRET + CLEANUP |
| One-off Workflow / PR | ALLOWED / CLOSE WITHOUT MERGE DEFAULT |
| One-off Lane Done Condition | EVIDENCE READBACK + CLASSIFICATION + SAME-TASK PR CLOSE WHEN NO NEXT RERUN/GATE |
| Closed temporary PR as provenance | ALLOWED / PREFERRED OVER LONG-LIVED OPEN PR |
| Temporary branch deletion | SEPARATE DESTRUCTIVE CLEANUP / NOT IMPLIED |
| Reusable Harness Main Adoption | REQUIRE EXPLICIT REUSE DECISION |
| Repeated Version Lane Identity | SINGLE-SOURCE SPEC + PRE-TRIGGER `audit-rendered` / NO RAW COPY-REPLACE |
| Exact Worktree Binding | SHA + Tree + Version + clean checkout / FAIL CLOSED |
| Mutation-prone Test Isolation | DISPOSABLE DETACHED WORKTREE / ORIGINAL SOURCE UNCHANGED |
| Nonzero Isolated Test Command | UNRESOLVED_TEST_FAILURE / NOT PRODUCT FAIL UNTIL CLASSIFIED |
| Gate Ownership Isolation | PASS / NO GLOBAL TEST-DISCOVERY COUPLING |
| Release-capable Trigger Boundary | PUSH REQUIRES DEDICATED BRANCH / HISTORICAL EXACT RELEASE PREFERS MANUAL |
| Machine PASS Self-sign by AI | FORBIDDEN |
| Runner Failure = Product Failure | FORBIDDEN CLASSIFICATION |
| Private Hosted CI `runner_name=null + steps=[]` with healthy Public Runner | `BLOCKED_INFRA_PRIVATE_HOSTED` / NO PRODUCT FAIL / NO REPEAT EMPTY RERUN |
| Specific Billing / Budget / Payment Cause from zero-step fingerprint alone | NOT_PROVEN |
| Third Long-term Test Space | NOT ALLOWED BY DEFAULT |
| develop Sandbox Divergence | RECORDED / DO NOT MECHANICALLY MERGE |
| Runtime/Product Version Change by Rebaseline | NO |

## Current Gate

```text
PUBLIC RUNNER AUTHORITY: CURRENT
PUBLIC-SAFE BOUNDARY: LOCKED
TEMP WORKFLOW CLEANUP CONTRACT: LOCKED
PRODUCT BLOCK: NONE
```


## SYS03 Pages adoption gate

S03_PAGES_EXECUTION_ADOPTED=YES

| Gate | Acceptance |
|---|---|
| Trusted main | Actual PR-only protected main, no administrator bypass, no force push/deletion, required check bound to GitHub Actions, independent Owner exact SHA/Tree review. A candidate-owned check cannot approve its own changes. |
| Production Environment | Exact reviewed main branch for shared deploy/probe and APP manual sync; historical tag admission is not an active writer and may not be routed; no administrator bypass, existing secret scope, no broad branch/tag rule or ordinary test Environment attachment. Actual platform configuration independently verified before activation. |
| Identity | Exact merged owning/GOV/S03 current plus exact static delivery identity. Software/formal-release mode keeps Tag/Release/Asset checks; retained-static Pages mode instead binds source/tree, retained hold, actual bytes/SHA256 and approved public inventory, via the existing shared fixed-control workflow, exact protected main commit and actual successful main security job, after independent platform admission. Historical mutable writer is retired; no denied-operation fallback. D01 remains revoked. |
| GET-only probe | Trusted exact main, fresh created Owner comment, first unique run, fixed project, actual successful read-only Provider proof before production GO. |
| Production | Fresh exact Owner deployment request, approved public compiled handoff only, locked toolchain, no private credential in provider job, exact canonical source and native deployment inventory, anonymous all-file bytes/security and actual owning browser proof. GitHub Release is not required for retained-static Pages deployment. |
| Failure | No retry of security denial or provider write; classify actual observed source/unknown, no auto rollback. |
