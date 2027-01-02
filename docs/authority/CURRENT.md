# system-runner-public · CURRENT

> 唯一 Current Infrastructure Authority 入口

## Current Truth

```text
Role: Public-safe GitHub Hosted Runner + Evidence infrastructure
Canonical Branch: main
Private source persistence in public Git/Artifact: FORBIDDEN
Transient private checkout: ALLOWED under runtime secret + cleanup
One-off project PR/workflow: CLOSE WITHOUT MERGE by default
Runner activation: ON DEMAND ONLY
```

## Read Path

普通已路由到本 Runner 的 bounded task：

```text
CURRENT
→ task-relevant workflow / harness / script only
→ task-relevant Run / Job / Artifact / Evidence only
```

只有 Runner governance / authority change 才扩展读取：

```text
INFRASTRUCTURE_CONTRACT
→ SSOT
→ ACCEPTANCE_MATRIX
→ affected workflow surface
```

禁止为了“完整”机械读取整个 `.github/workflows/`、全部 Harness、全部历史 Evidence 或 README。

Active workflow 名称、数量、Run / Job / Artifact、临时 branch 与 trigger 都是动态 Git / Runner Truth，需要时 live-read，不复制为长期 Current 值。

Historical sandbox / request / trigger files are execution provenance, not Current Contract.


## On-demand personal Hyper-V sessions (Owner 2026-12-21)

Apply the existing GOV-DOC Infra Authority §§1.2–1.6 and owning repository native execution contracts. A personal host is available during Owner work sessions, not a 24-hour service. Normal shutdown/offline is expected availability, not an infrastructure incident. Keep existing autostart and recovery; never require the Owner to keep the PC running or change a healthy host.

- Use native GitHub Run/Job truth for repository-scoped tasks; the existing Public admission queue is not a second scheduler for them. Distinguish queued/assigned/running/terminal. Calculate queue delay from Run creation (or the actual job eligibility time when available) to the assigned Job's actual start; calculate execution time from that Job start to completion (or current observation while running). A Run's creation or run_started_at alone is not an execution timeout. Preserve existing job/command limits and provider queue-expiry limits.
- Before cancellation, inspect the exact current Run/attempt, Job, task scope, source/tree, replacement or supersession evidence and outstanding delivery obligation. Keep valid queued tasks across offline periods; cancel only confirmed obsolete, superseded, duplicate or genuinely stuck tasks under the original authorization. A quiet log, offline Runner or old creation timestamp alone is insufficient. Never delete Run history, logs, valid evidence or retained original bytes. Recheck current state before an authorized cancellation and verify the terminal result; no blind or repeated cancellation.
- At the next normal boot, reuse the original registered Runner and read actual assignment/steps. If the original request is still queued or active and valid, do not dispatch another. A shutdown-interrupted Job is not a product failure: determine its actual terminal result and cleanup, and verify existing evidence/artifacts against exact identity. If remote state or cleanup is unproven, keep the existing safety hold, not an automatic replay. Once the original contract permits recovery, continue only the unfinished phase, using the original retained bytes and valid tests; do not reset consumed retry budgets or bypass a denial. Existing remote lease reconciliation and native FIFO/resource locks remain unchanged.
- Independent authorized product work continues without waiting for this host. Use only existing suitable execution paths. No new Runner, Workflow, monitor, queue service, credentials, paid resources, or host/network configuration changes.
- Evidence of assignment after a prior wait verifies resumption of scheduling only. Actual interruption recovery and retained evidence reuse require their own real terminal/cleanup and exact-source proof; no synthetic or inferred machine PASS.

## SYS03 Pages · DEV01 retired, WEB01 direct static delivery (Owner 2026-12-11)

S03_PAGES_EXECUTION_ADOPTED=YES
S03_D01_PAGES_OPERATOR=REVOKED

The former DEV01/vf-ui Pages execution path is RETIRED. DEV01 v0.8.4 Tag, Release, eight original assets, and the historical locked v2/v3/v4 Pages-control tags remain immutable; the old D01 route must not be resumed, dispatched, deployed, rolled back or probed by a current main workflow. DEV01 now owns only Private design assets, Registry, installers and local preview. Physical Cloudflare vf-ui deletion is a final independent Owner dashboard operation; this main source change does not perform a Provider mutation.

WEB01 App manual-only sync, Environment credentials, unique writer and existing Provider safety boundary remain unchanged. Static template deployment may consume an exact retained tested ZIP/source identity without a GitHub Release. The legacy main writer and the unactivated DEV-only tag proposal are retired in favor of the existing shared fixed-control workflow on protected main. Each new retained-static deployment binds the actual current reviewed main commit, successful native security job, exact Owner request, registered site identity and original tested package. Activation requires independent review, actual exact-main Environment admission and matching GOV/owning target authority; no fallback from a refused historical tag. The historical APP manual control is retired as a current dispatch route at the shared-main cutover; historical tags remain immutable. No new workflow, Token, secret or Runner. D01 remains rejected.

## WEB01 App · manual-only operation

S03_WEB01_APP_MANUAL_ONLY=YES
S03_WEB01_APP_SHARED_MANUAL=YES

After independently verified exact-main Environment admission, paired GOV/WEB01 normal adoption and no active historical Writer, the unchanged Owner-facing no-parameter `pages-app-sync.yml` routes APP manual sync to the same shared protected main control used for new static template deployment. The independently revalidated child binds the actual Owner first run and current reviewed main commit, real main security job, exact approved template (existing Release or retained original), live three-document authority, approved projection, same production concurrency group, changed-only operation and anonymous byte verification. No other site is admitted through APP-specific catalog sync. Historical protected v5 and APP tags and existing evidence stay immutable; their historical admission is not a new active routing authorization. No recurring schedule, no restoration of legacy main or historical tag writer. If any required identity/permission/authority is absent, fail closed; preserve current site.

## Common static Pages target configuration

`ops/pages/targets.json` is the reviewed public-safe deployment target configuration. It binds target, owning repository ID, source directory, project/domain, artifact convention, delivery policy, authority route and verifier. A new site follows the same static bundle contract and requires its own approved target configuration and lawful Provider permissions, not another Workflow, fixed Tag, Ruleset or Environment. No arbitrary request-supplied repository, slug or path is accepted. Existing native exact-file checks and Provider identity, privacy, read/write separation, one writer and fail-closed gates remain mandatory. Actual platform admission and site delivery are separate from this source candidate.

## Reusable governance source verification

The existing shared public-safe test entry also admits GOV01/gov-doc only for the fixed `gov-source-review` test ID. It binds the real Owner PR, reviewed live main, exact source/tree and existing read-only credential before temporary checkout. The native GOV source commands are reused with an argv allowlist, never a shell or user-provided command; raw private output is suppressed, no private artifact is uploaded, and the checkout and private PR metadata are cleaned. No new Workflow, Runner, Token or per-version control. This capability requires normal exact-source security/functional review and actual execution proof before adoption; it does not authorize a GOV merge, release, provider write or bypass a rejected operation.


The existing Owner-comment shared test entry admits DEV02/dev-web for fixed `dev02-asset-review` (unit) or `dev02-architecture-review` (lint): exact same-repository Owner PR, current main ancestry, Repository ID 1486356994 and Source/Tree. The complete Git diff is limited to portable Storage/Security/Observability source and the existing selection/consumer test and catalog/manifest paths; no remote Apply, update/backup execution, workflow, dependency, VERSION or authority-gate changes. Fixed PHP lint, module canary, asset-pack tests and exact independent consumer are executed with bounded shared process execution, synthetic inputs, no inherited credential and sanitized results; temporary checkout, metadata and test workspace are removed. The existing Owner request provides exact task admission, not permission for arbitrary code. This is portable source/selection proof only, not full Starter, application acceptance, release or Production. No additional workflow, Runner, Token or manually dispatched DEV02 profile. The architecture-only profile runs just the owning workflow's three existing GOV checkers, verifies the live GOV main and same private Repository ID before executing from a separate transient checkout, and cleans both checkouts. It retains the same portable diff restriction and does not repeat accepted asset tests. Prior DEV02 remote Apply denial remains outside this route.

The same merged Owner-comment entry admits `DEV01/dev-ui` only for fixed `dev01-page-review` (normal, build, PUBLIC_SAFE synthetic host inputs; no raw logs, screenshots or artifacts). Require exact same-repository Owner PR, Repository ID 1480367609, live main ancestry, exact Source/Tree and modified existing regular files in the admin page/Registry consumer allowlist. Reuse the three owning architecture commands, frozen npm lock, existing Registry tests, typed build and existing selective consumer Chromium 390/768/1440 check with scrubbed environment and bounded cleanup. No workflow/lock/VERSION, private evidence, remote Apply, Release, Pages or Production admission. This is independent asset consumption evidence, not actual product runtime approval.

For the frozen APP03 v2.8.14 #83 only, the same registered read-only Owner-comment entry admits `P04/app-cloud/p04-source-structure` after the native architecture checkout lacked a credential input. Exact reviewed Source/Tree, original PR base, reviewed current main and GOV main are mandatory. It reuses the existing private-read secret in the transient checkouts, never supplies credentials to the fixed six owning architecture/health/schema/negative-fixture commands, compares the canonical manifest to the original except the reviewed repository-name field, verifies cleanup, and publishes only sanitized structural receipts. No build, product runtime, original asset, channel or release operation is admitted. No new workflow, token, Runner or permission.
For current APP03 product maintenance candidates, the same source-structure entry additionally binds the unique open same-repository Owner PR, permanent Repository ID, actual Source/Tree, live main and actual Git merge-base, and live GOV authority. The product diff may also modify existing non-executable regular files `CHANGELOG.md` and `docs/operations/package/RELEASE_NOTES.md` when `VERSION` changes. The full diff goes through all six checks with the canonical architecture manifest, protected test gates, scrubbed environment and cleanup. Historical #83 restrictions remain intact. APP06 canonical app-adops uses the same Owner-comment lane for fixed p08-stack-contract: permanent repository identity, exact same-repository Owner PR, current main ancestry, complete control-only regular-file diff, original foundation/negative and focused recovery-guard tests. No raw private logs, artifacts, credential-bearing test process, remote Apply, build, hold writes, release or channel action. This proof is not full native upgrade acceptance.

The same existing Public-safe entry separately admits `p04-control-review`
for exact same-repository Owner APP03 control-only PRs. Its five fixed paths
are the Publisher's reviewed APP03 control profile; complete current-main
and candidate inventories, regular blobs, exact Owner PR and GOV checkout
are verified before any candidate execution. Only fixed credential-free
workflow/inline syntax, actual architecture diff and synthetic wrapper
receipt/handoff tests run, inheriting previously accepted local guard/TLS
tests. No product build, real release/channel read, private hold write,
arbitrary command or Production operation is admitted. The actual successful
run and cleanup are required by Publisher's reviewed control identity mode;
the real product upgrade and original retention remain on owning Hyper-V.
No additional workflow, secret, runner or infrastructure.


The existing Public-safe Owner-comment entry additionally admits only the two source-reviewed DEV03 and WEB01 native control candidates under fixed `native-control-review` profiles. The historical profiles remain valid; subsequent WEB01 read-only control reviews use the same existing entry and bind a normal private Owner source-review COMMENT to live PR/base/Source/Tree/workflow blob, without hardcoding a new PR or version. The candidate cannot attest to itself; the trusted main reader verifies the exact review record and preserves all other jobs, triggers, permissions, credential inputs and cleanup outside the existing read-only job's reviewed build body and immutable DEV01 checkout pin. The COMMENT is not a GitHub approval or machine PASS. No candidate command is executed in this independent review; normal merge and actual product execution remain separate. Exact private repository ID, Owner PR, Source/Tree, regular workflow blob, live main and GOV identity are independently checked before checkout. Trusted machine checks verify the exact reviewed workflow bytes, existing WEB01 job preservation, read-only permissions, Owner/Runner gates, shell and Python syntax, physical lock and cleanup contract. No candidate workflow commands are executed or credentials passed to candidate code. Previously accepted functional fixture evidence is retained; actual native lock admission, product execution, retention, release and deployment remain independently required. No new Workflow, Token, Runner or platform.

The same existing `native-control-review` entry admits APP102/app-wp-ops only for the exact same-repository Owner control PR modifying the existing native acceptance workflow and its existing static test file. A private Owner COMMENT binds the live base, Source, Tree and both reviewed regular blobs; no candidate self-attestation. Exact full inventories and parsed YAML preserve the original retention job, credentials, triggers, runner, lock and cleanup, including shared aliases. The independent review parses but never executes candidate workflow commands; the existing owning GOV bridge, real Git architecture, static contract, existing static fixtures and locked Node typecheck/build use fixed commands with scrubbed environment, no raw private output or artifact, and the existing cleanup. The already verified added admission fixtures are not repeated. No product package, official cache, hold, release, distribution or Production admission; actual owning maintenance execution remains separate. No new workflow, credential, Runner or control layer.

For APP102 #421 only, the existing `native-control-review` additionally checks #473 exact Base `31193af9a5c7b66dfba5b94145ff3709ccc0b54f`, Source `953b981322f0c701a9039656e6979878e767481b`, Tree `600f51b1daefb1661c4aca06ab60867c0a2cd578`, with five fixed regular-file blobs and authenticated private Owner source-review COMMENT. The prior native/retain jobs, permissions, triggers, concurrency and cleanup remain identical. The added single fixed joint-business job may only admit the same-tree merged #473 and consume the three frozen issued assets plus the previously authorized licensed synthetic fixture, using the existing owning token and existing read-only dependency credential in a separate exact-GET input phase. No cross-repository product source checkout or credential in product execution. Independent control review parses only the reviewed new Python/PHP and workflow, checks the exact delta and existing owning static gates, never executes candidate input, native test or credential-bearing commands. The isolated WordPress/MariaDB, browser, physical lock, actual input readback and cleanup remain separate native machine gates. APP101 #385 is excluded; no new workflow, Runner, credential, release, channel, Production or permission grant. No subsequent source is admitted by this frozen record.

APP102 #474 was the bounded native-tool-lookup successor to #473 after actual native executable preflight failure (Run 52727001141). Exact Base `bc1fdfd689a0f9c09f110dacdeea51698c0bd09b`, Source `a41e1425997d541d6748fceedefa3d8725c8b6a2`, Tree `bae61f35adbdad47c26779eeefdb0b285baef67c`; only the existing workflow and joint native helper are modified. Restore the existing trusted Runner executable lookup and report fixed missing tool names; no installation or host configuration change. The reviewer pins both changed blobs, preserves all previous files and compares the entire workflow byte-for-byte except the exact successor request identity and helper pin. No additional access, credential, test profile, or #385 action. Actual native proof and cleanup remain required.

APP102 #475 is limited to the actual FFmpeg missing dependency after Run 52728290903. Exact Base `9ae6b5e4f5f1ba6ff675b653e42eea713a255496`, Source `2d6a39fef333f6545a0708663253ffbc03009f3e`, Tree `2967b7530a19daf0bc1ca658ee2c1ae9054c0484`; only the existing joint helper and its fixed request pin change. Reuse trusted FFmpeg when present, otherwise a fixed upstream imageio-ffmpeg wheel with published SHA256 and one exact ELF member in the isolated job directory; preserve real decoder, originals, permission, physical lock and cleanup gates. No new public control mechanism or host installation. Actual native execution is still required.

APP102 #476 is limited to the actual unclassified pip wheel download failure (Run 52732978727). Exact Base `33f88263c8de1b49156e40ffe44805ba9c1e4bab`, Source `e206241b736d4e1d9a7a32eaa3238c25dc0e1824`, Tree `806672e484fe457001182a0a824b45b65c1433e6`; only the existing joint helper and fixed request pin change. Acquire the same immutable wheel directly via the existing curl, no redirects, credentials or TLS relaxation; verify published SHA256 before archive parsing, and preserve the original real decode and every product gate. Report only bounded transport/HTTP categories; no automatic retry. Existing control mechanism and earlier review proofs retained. Actual machine execution is still required.

APP102 #477 is limited to the unclassified browser-dependencies failure of Run 52734353601 after real FFmpeg startup PASS. Exact Base `83c4146e576f323ff69c82aeef36bbb0272f4bdf`, Source `5afca932ed25a04f63c9fbf541f984398d869641`, Tree `33fdd85bd73529a1202c8c0d520c5b4219387d19`; only joint helper and fixed request pin change. Consume the existing exact Python browser lock, trusted cache scope and common Chromium launch program; verify the two original locked wheel SHA256 values from exact cache bodies or immutable official HTTPS wheel URLs before offline installation, retain dependency check and real launch. No host configuration, browser revision, new dependency or business assertion change. Preserve previously reviewed workflow and execution gates. Actual native terminal and cleanup are still required.

APP102 #478 is limited to the actual joint-fixture-seed exit 1 after real browser, FFmpeg, WordPress, database and issued component activation success (Run 52738348152). Exact Base `7df3995184a24b84eef1bdc974448c4590c44854`, Source `34cc278c46097c9fae3194ba34ce4699555b1983`, Tree `9ce497b7d85c1ffb2e9d71797efd19ee3527905b`; only the existing joint helper's bounded fixed-code failure receipt and fixed request pin change. No fixture, business assertion, permission, dependency, release or Production change. Prior review identities, physical lock, actual business gates and cleanup remain required; no new control mechanism.

APP102 #479 is limited to the actual `ISSUED_RUNTIME_IDENTITY` failure in Run 52744482498. Exact Base `986cb429e923dddc24b98bfabcd146ed62da4dba`, Source `7492172bbf5456ab07cca95115c1476012b2d374`, Tree `f558a20197be49cae9497f6a377d7b2cea425f28`; only the existing isolated native helper and exact request pin change. Native installation and activation are separated, with actual active/version readback before the unchanged compound fixture assertion. Individual mismatch remains unproven until actual execution. No new dependency, permissions, control mechanism, host change, release or Production; previous source, business, lock and cleanup gates remain.

APP102 #480 addresses only the actual `ISSUED_RUNTIME_VERSION_POLYLANG_PRO` failure of Run 52746505994. Exact Base `ba679a24cfe069e448603f83d913d6d6a5b85122`, Source `8fceada7f077212abf1aeec8574a27f3cf6d9897`, Tree `711e6f68d3471363350ca05d3b60adc2e4241c6b`. Stage the same licensed SHA256-verified archive only inside the disposable site, verify member bytes, native activation and exact 3.8.2 header; the previous compound fixture check, VF native product install and all business/security gates remain. No replacement licensed input, host change, release, Production, new permissions or execution mechanism. Actual native proof and cleanup required.

APP102 #481 addresses the actual `ISSUED_RUNTIME_VERSION_VF_TOOL_M3U8` failure in Run 52748040205. Exact Base `53aae0dd03b94a87966316890bfbf8f43eb79d5d`, Source `b227bb954f09cd5fe7dccf681be78e28dd7bf0e0`, Tree `68993085e3b4a08e1061e8dd0f04bd8d9932f719`. Preserve native product installation, compare exact installed main members to original archive bytes, require complete WordPress native active/header checks and exact loaded M3U8 runtime identity in one readback. Prior verified licensed fixture, dependencies, fixture compound check and business/security gates unchanged. No new mechanism, host change, release or Production. Actual native proof and cleanup required.

APP102 #482 addresses actual installed main-member mismatch `ISSUED_MAIN_MEMBER_PLUGINS_VF_TOOL_M3U8` in Run 52757493047. Exact Base `82476d0e663ee6a9bd378ef191803ca252d6bc78`, Source `65eb0962d6fa4fcb4d5c752e4b20a0b3839f5d2a`, Tree `ded70347fc56ff44db0fdcc34ab78116851d2478`. Use the existing native local ZIP install overwrite only inside the fresh isolated site, verify exact original hash, scope and installed main bytes before activation, and preserve native activation, post-activation identities and all existing business/security gates. No requirement bypass, new mechanism, host change, release or Production. Actual native proof and cleanup required.

The existing `native-control-review` entry retains APP101 control exceptions #420–429 with their original scopes. Other APP101 PRs may only modify the existing mobile browser helper and its matching workflow pin. Only literal VF locator names may change in the two browser functions. The remaining Python syntax tree, locator kind and visibility must match. The workflow must be byte-identical apart from the exact old-to-new helper blob pin. Keep the fixed read-only dependency phase, lock, cleanup and owning static checks. The reviewer parses changed helpers without executing them.

For APP101 #385 only, the existing native-control-review admits #457 exact Base `980ffc2f3382ee6eb6e20dd10a38d9749e89a61b`, Source `92b23beb2e2cc708fc5e95314a63a70f98859d2a`, Tree `d8bf5078ddc0608861d9cf6fd948937169b0af62`, two exact modified regular-file blobs and authenticated owning source-review COMMENT. Reversing only the pinned diagnostic spans must restore both prior files byte-for-byte. All existing workflow jobs, request denial, assertions, private dependency access, permissions, lock and cleanup are preserved. The independent review parses the workflow and helper and runs existing owning static checks; it does not import the candidate helper or execute native requests. No other candidate or subsequent source, runtime authorization, new runner, credential, release or Production action is admitted.

For APP101 #385 reconciled candidate only, the existing `native-control-review` additionally checks #458 exact Base `e522c60aa1d759412cceaa3d3cd8e4899e9ec539`, Source `532d589f0224f72b6e35bfedfe8ee97779bceb3b`, Tree `0f2a498311c342fd838487903d062a09849c00f8`, one exact modified regular workflow blob and the authenticated private Owner source-review COMMENT. Five exact bounded spans reverse to the entire previous workflow byte-for-byte. The unchanged historical drift verifier, browser network denial, helper, other jobs, credentials, permissions, lock and cleanup are retained. The new exact product identity `57528ba582ffa085ffed1e4bb8bcc079ca8dc4a0` / `3dcd33508ce22ce6b34719caf333f5cf4b79ae46` still must pass the original native gate with its additional original-patch ancestry, exact regular-file and current-main identity proof. Independent review parses only and uses existing static checks. This record is not a native machine PASS, a general admission, or authority for any other candidate, new runner, credential, release or Production.

For APP101 #385 static-only successor, the existing `native-control-review` additionally binds #459 Base `49247161591a80c9ce7a218b5c0d938566422f6e`, Source `0f1f04cff2e6ab3211080117ce1507ce0a992da5`, Tree `83caa7753f05cacac7681f020972cf54e8b7245e`, two exact modified regular-file blobs and authenticated source-review COMMENT. The fixed spans restore both prior files byte-for-byte. Exact product successor `d291d4e390a24231ba565b6a57c7c399050c075c` / `482fb4e2529920cfecec8a1be2d56631aa168f72` must retain the original ancestry, exact product changes, current-main drift and all Provider, capture, browser network-denial, cleanup and real static assertions. The already proven nine live cases are retained; only the remaining nine real static cases and necessary setup/regression are executed. Review parses only and runs existing static checks, not candidate network execution. No new gate, runner, credential, other source, release or Production authorization.

APP101 #460 reuses the #459 exact static-resume reviewer for Base `b23e8a813e99adae6f3e85704ba62ef1def76570`, Source `2febb9dfcda82a92b819406d6087f254f23b2f89`, Tree `9a220ae5e14342353f2046fd94dc6152feee1ab3` and two exact regular-file blobs. Product successor `d291d4e3` is unchanged. The only new capture adaptation preserves the exact issued Checker bundled sample as an absolute URL on the isolated static origin; existing Provider URL security, all browser and capture assertions, original history and drift checks, authenticated source review and cleanup remain required. Run 52758930600 / Job 163294402274 proved all three static Player cases; nine prior live plus three static Player cases are retained, and six real static Checker/Embed cases still require actual native proof. Same existing review and static checks, no additional execution mechanism or general admission.

For APP101 #462 only, the existing native-control-review admits #464 exact Base `f9e2313a2232b92b567a6461ee162c0583923f29`, Source `49c0f946596e4d553502f0b5354054cb3451ff07`, Tree `555a3a80c6c90e0583c6739d0511ef134fb8e4f6`, workflow Blob `cde251510ee8cbfb514be743c327c1ff6a9b28d4` and added native fixture Blob `406e1a79439fa5ef23afe8e431ac06907827020e` with authenticated owning source-review COMMENT. Eleven exact bounded reverse spans restore all prior workflow bytes. Other jobs, native permissions, Owner/freshness/checkout/physical-lock/cleanup and all original profiles remain unchanged. New isolated measurement only binds #463 original Source `fe4ca8d6317fd5b5fdf64e543687c316dc54e06f` / Tree `77a671919da1054c36bc4f201a1d4241a326377a`, two fixed issued component originals and the existing public dependency/WordPress/Simply Static/Ops/Chromium harness. The separate exact-GET dependency stage uses the existing read capability only, never passes credentials into site/browser execution, and verifies original identity and bytes. Independent review parses syntax and runs existing owning static checks; it executes neither the candidate dependency reader nor the native fixture. No policy, credential, new workflow, runner, release, channel, Production or general candidate admission. Actual static artifact and measurement are independent.

APP101 #465 is the exact install-readback-only successor to the already merged #464, Base `54e59d277eecb48752ba3a866afa663d9876a316`, Source `b64f78d01889c30a02c7238f8f97111c356d4d6a`, Tree `c6b01de953370df80c9aefe52cc1598523ca6bf1`, workflow Blob `9a21ecd70f18b7ce01ab785561f514d0c2129302`, helper Blob `bfc04455f7361cb22567615d9a251f5408ec10c6`. Same independent existing review with authenticated owning source-review COMMENT; exact regular modified blobs and bounded reverse spans preserve all unchanged #464 bytes. No new job, profile, permission or dependency. The actual prior Ops native install succeeded but subsequent exact installed check failed without a detailed assertion. The successor adds bounded assertion/readback diagnostics, checks the issued member counts, and allows one documented inert native overwrite only on an actual file-inventory mismatch within the disposable site, followed by the same strict original file/digest equality. Unsafe scope or original mismatch fails closed; no changes to the already proven #463 measurement program, formal originals or production. This review verifies only the new control delta, not product or browser PASS.

APP101 #466 exact native slug-only successor to #465: Base `03bb821bb72f3a65893374d492fc641640a076e8`, Source `2bc3adfce5eb20c46256b57e1418720e22485e86`, Tree `c52d7c7c4a14fda5b43f0e283955ef26492bc1f0`, workflow Blob `ca5b05d3b46ff5f908582498b3d3584db01245d2`, helper Blob `da38d80cc6c287a9202b1303eab1fcb13c66f93f`. Reuse the existing exact install readback review, only this successor's regular blobs and reverse spans; authenticated owning source-review COMMENT, unchanged native jobs, permissions, credential scope, locks, prior profiles and cleanup. The actual prior native install exited zero but canonical directory was absent. The isolated native install explicitly binds the permanent slug using an exact byte-identical local original copy, native plugin root and installed path readback, and unique directory creation. Full file inventory, SHA256, safe directory and link checks remain unchanged. No new job, profile, diagnostic framework, product source or policy change, release, Production or general admission. Prior #465/#464/#463 evidence retained; runtime proof separate.

APP101 #467 exact original-member-count-only successor to #466: Base `9feb7c5648035a3a6e534931bad896e092dbfa79`, Source `01dd61b6723e4882ba008e8f190d165631e2ee0a`, Tree `830814b33a7cb54e1af737b29e89063facfde9b6`, workflow Blob `1238612cfe887f11144f19f14d35c4c9d2368346`, helper Blob `735efcb5538ea5a0b486b50ab6d0f06099f7f4f8`. Reuse existing exact install review with these fixed regular blobs and reverse spans, unchanged prior scopes, authenticated source review, job/permissions/credential scope/lock/cleanup. The actual issued APP103 v1.25.107 ZIP has 607 regular members under the canonical slug, while its runtime fingerprint counts 604: PACKAGE_PROFILE.json, README.md and public/dependencies/hls.js/LICENSE are excluded only from that owner runtime count. Full installed verification must continue to include all 607 files and digests; no product source, original bytes, scope or safety gate change. Only new delta review, no new execution profile, release or Production; actual runtime proof separate.

APP101 #468 exact authorized isolated fixture successor to #467: Base `68f7f7d366e73cd24ec585cf49cf626c871b0feb`, Source `4d62bdef1b7252812412cbec855b3f74dd2e6be1`, Tree `7c534b78cdf7bc6eb94b0b898b998cd53187eb08`, workflow Blob `7ba1b3b61a761e816fa1651291bac123a747dafa`, helper Blob `79cd6b08bc32d385ed7d0a903aaf71de39a4e2a4`. Owner approved request 8279144465 only for #462 isolated licensed input. Reuse existing exact review with fixed regular blobs and reverse spans, prior scopes unchanged, authenticated source review, unchanged job/permissions/credential scope/lock/cleanup. Existing private read step consumes only the additionally authorized exact licensed fixture, verifies original bytes/digests and safely stages full member inventory in disposable WP, no public artifact/cache or persistent copy. Fresh native activation, six persisted page identities, bidirectional translations and exact URLs; original Ops/M3U8 installation block unchanged. Existing static candidate pipeline and #463 measurements unchanged; additional player-only CLS observations on the same isolated candidate. No product source, release, production or general admission. Review does not execute or access the licensed ZIP; actual isolated runtime proof separate and cannot prove free-version production compatibility.

APP101 #469 exact native activation successor to #468: Base `7b24db715a4eac1ae25a834fe767d00b5b8f33f9`, Source `94e9d7fbb8133471c9560801f9964a403d02ce62`, Tree `9fe71d07aa702bcbbeb3ebaf514ef1d9dfe28f5b`, workflow Blob `c2cb516324fe7636491716e1faf56903fc627622`, helper Blob `dd1f320295ba5e1ed3879ebb1341a9a7c3acf045`. Reuse existing exact review and prior authenticated source-review, scope and cleanup gates; only the new fixed blobs/reverse spans. Actual #468 Job 164528180446 verified licensed original and 849 installed file digests, CLI activation exit zero but fresh active-state exit 1. This successor reuses existing authenticated WordPress core activation contract with exact licensed member and fresh loaded/header/API/active verification; no forcing options, original/installation changes, new jobs or permissions. Retain all prior proofs and #463. Isolated licensed proof only, no release/Production; actual runtime separate.

APP101 #470 exact component readback successor to #469: Base `3850f413d8f7682fb5768ac598e9a3202e41cd8d`, Source `91e2598cfeba31172081f301427066666ade67d2`, Tree `40d58333d370dde7275ae30b31426a8d13b7f4bd`, workflow Blob `4981aa4aaf80fb2f213a60960bd1dc91a7ee92aa`, helper Blob `78c4346afc13dc41a5ce3d269c32776bf67ea52c`. Reuse existing exact reviewer and prior scopes; only fixed blobs and reverse spans. Job 164530890930 observed composite identity failure after verified licensed activation and issued installs; individual cause not recorded. Use APP102 actual stored/effective/active/loaded/header checks and original API/language/permalink checks individually. Only observed wholly absent native activation with correct installed header can use existing authenticated WP core activation; partial state or other mismatches fail closed, never force options. All original installation, license, route/static/SEO/measurement conditions, prior proof and #463 unchanged. No new jobs, credentials, permissions, product source, release or Production. Independent actual runtime proof separate.

APP101 #472 extends the same independent review to the two exact cached-wheel handoff blobs following #471. All prior source, tree, review, scope, syntax, cleanup and machine execution requirements remain in force. No candidate code runs in this review.

APP101 #471 exact browser dependency recovery successor to #470: Base `c2bb4636b7b117babff32a350b9808a5c5e7cf91`, Source `75a7d6c5b7729954518db961e3f523b3eb364379`, Tree `1cbe680e01385a1f22ea248ba2800d7714aa874e`, workflow Blob `c75d96ce2e29941e9dcbdf347c2b0b573048b47f`, helper Blob `b3c4e15a67b5e82c54797b08f6a48c31a8960f0e`. Existing exact reviewer, authenticated private Owner source-review COMMENT, fixed ordinary blobs and reverse spans only. Actual Job 164540008160 failed browser-dependencies with unclassified exit 1 and cleanup PASS. Reuse previously reviewed APP102 #477 fixed wheel/cache mechanism only in APP101 measurement mode; common lock, Python profile, pinned digests, cache trust, offline installation, dependency check and actual Chromium launch retained. No other profile, product code, business assertion, credential, workflow job, permission, host change, release or Production. Previous scopes unchanged. Actual native proof separate.

For subsequent APP101 ordinary render/search maintenance, the existing workflow-only `native-control-review` scope additionally checks the bounded maintenance-cohort adapter by full-byte comparison against trusted main after removing only the fixed adapter and validated literal records. The authenticated same-repository Owner review of live Base/Source/Tree/Blob, ordinary-file inventory, and owning static checks are unchanged. Candidate PR numbers are not a reviewer allowlist; each record binds its exact Source/Tree, bounded render/test paths and existing test profile. Historical profiles and identities remain excluded from the new cohort; permissions, credential-bearing code outside the fixed adapter, checkout, shared physical lock, generated-byte checks, cleanup and all other workflow bytes must remain unchanged. Later cohorts can change only the reviewed literal records and bounded base/profile selectors; the review parses syntax but never runs candidate workflow instructions. Actual native admission, affected product tests and normal merge remain independent. No new workflow, credential, repository access or Runner.

The existing APP101 native-control-review additionally admits only the Owner-authorized four-file exact product proof adaptation: Base 0917c7b44aeda21ba60202d87e2c6367e0db8617, Source f3e6a077e5f407beb803717117ad1827b77fcc1f, Tree 9625b14f23697e9107596ee98c70b98e529d8e53, fixed four regular blobs verified by the trusted reader. The same authenticated Owner source-review COMMENT, full Git inventory, exact checkout, unchanged other jobs/credentials, static syntax/GOV/architecture and transient cleanup are required. The reviewed candidate contains only the owning native proof adapter, synthetic fixture and tests: fixed same-repository generated-asset build, separate bounded run-owned handoff after locked execution-workspace cleanup, and navigation/search/reading browser proofs. No candidate workflow instruction or added helper is executed by the review. After the original #433 asset has been retained, a workflow-only successor may replace exactly its two literal candidate records (including the single generated JS path); all other reviewed workflow bytes, original build-only identity and historical pins remain immutable. This source review is not machine execution, release, or a platform permission grant. No new workflow, credential, runner, or repository access.

For the explicitly approved #432 failure diagnosis only, the existing reviewer admits the exact three modified ordinary files on Base a12a52d42a9ce579dadebaf2dfee4b4dc782d51a, Source dd0d9637f609f3240462cba571f27f9de00ebab5, Tree 09a07ba741cd0fa2b597de9318aec5b485d3d43a. The fixed reviewed hashes, authenticated Owner COMMENT, live base, full inventory, syntax/static checks and transient cleanup remain mandatory. The native job is identical except the reviewed native proof body's helper pin and fixed allowlisted diagnostic receipt; all other workflow bytes are bound by exact Git blob. The reviewer never runs the changed helper or workflow. The later #433 two-record handoff may use this exact reviewed workflow as its prior; all other conditions remain unchanged. This does not admit a new build transfer, write capability or arbitrary task.

For the explicitly authorized #439 workbench and #432 targeted runtime cause proof, the existing reviewer admits exactly two APP101 scopes on Base 49c5c94a281e5abbbfd32b0ed6e39b3ce347cfb3: control Source c15221a87154348c866eb2f90af2b0b6a0bbae28 / Tree ecb170ad3b78cfe0dee2e4dbdb27609f15bab11c (four modified regular files), and product Source ae19e7ae82a77bbad257361923ba1dd8e6d71d36 / Tree ea136d6cfa1223568169de8be94f503b212c77a8 (eight exact regular files, unchanged workflow). Both bind the authenticated Owner COMMENT and fixed full Git inventory and blobs. The control changes only the two existing admit/native_proof step bodies; fixed syntax, owning static checks, read-only permissions, other steps, triggers, checkout, physical lock and cleanup remain required. Actual native #439 proof uses only a disposable WordPress session on the isolated database, one exact overview, fixed read-only refresh POST with existing capability/nonce, no arbitrary admin mutation or external traffic; computed render/viewport checks and in-memory screenshot digests do not claim durable screenshots. #432 failures expose only fixed categories, not raw private output. Independent review executes neither candidate workflow nor changed helpers/product code; product static scope uses existing unchanged checks. No new workflow, permission, credential, runner or source transfer mechanism. #433 remains subject to its separately reviewed exact generated-asset handoff and legitimate retention.

The #439 native fixture-only follow-up is exact Base dca8b27e7dbada9f623b09915eb8d28d7e52ad14, Source 932081f6b53af5ebae539be95584118e66a8cdba, Tree eb538b14700a7744954bc6d3bc8eed3ed1a56c3b: two modified regular blobs. WP-CLI background manifest lacks the owning capability map; the reviewed fixture loads the existing v6/security-capabilities.php before its unchanged user_can check. The workflow differs only in its exact fixture hash pin. Full old/new byte equivalence outside those two changes, authenticated Owner COMMENT, regular-file inventory, syntax/static review and transient cleanup remain mandatory. No role grant, permissions change, candidate execution, new runner or workflow.

The #439 isolated WordPress core compatibility follow-up is exactly Base 6e5446df068d86f817e364111d83dcc56f640a17, Source a2b81323673cea8cace79fe61dc7011b65800950, Tree d97b6fba0aa0e40eb317110ee75d799fa6875f77: two modified regular blobs. Existing native user preference preload for a fresh disposable user and the native admin-only CONCATENATE_SCRIPTS=false setting address reproduced WP 7.1.5 core behavior, without changing the existing request guard, product assertions, authorization, sessions, runtime permissions, lock or cleanup. Exact whole-byte equivalence except those two additions and the fixture pin; authenticated Owner review and fixed static checks. The independent reviewer does not execute candidate instructions. No product candidate change, generalized execution or new workflow. Existing #433 generated-source review remains unchanged except this exact approved prior flow identity.

APP101, APP102 and WEB01 use one PR file listing verified against both full Git trees. The authenticated private Owner source-review COMMENT must still bind current main, Source, Tree and all changed blobs for each reviewed successor. The listing stays local to metadata validation. Product tests, merge and release remain separate.

For APP103 #218 only, the existing native-control-review admits #220 exact Base `f6686c75b986966d21bd3d5afe62c9faf222c43d`, Source `06195c01a714890f50a229397fbcde1c7ed33024`, Tree `ab15bdfd0c42c2d1d9c685e870eb7fc8ef4a1bab`, workflow Blob `865e0df5e788708197bdd0040007cef878ff1a8e` and existing browser helper Blob `911ada25745bb6f24f65376f0453d1b915f63121`, with authenticated owning source-review COMMENT. Exact regular files at both ends and bounded reverse spans restore both prior files byte-for-byte. Other jobs, permissions, Owner/freshness/checkout/physical-lock/cleanup and all original profiles remain unchanged. The single new profile binds only original #219 Source `b8f19599d83e07c593756db2c2d433a9a912351a` / Tree `733614d225368379ceb595669daac8b4f4a7e507`, fixed R3/R8 scripts and isolated Chromium synthetic fixture. The review parses workflow and helper syntax and runs existing owning static checks; neither candidate workflow instructions nor helper are executed, and no private source is published. Original static product evidence is retained; actual native runtime and browser proof remain separate. No new credential, workflow, runner, platform, release, channel or Production permission or general successor admission.

For APP103 #218 only, the existing exact native-control-review additionally admits the single workflow-only #221 browser-proof successor: Base `eeb65e2474382ad990b8249f5d8fed94bef1def2`, Source `91a75a2cf575ab6dec40cc11fd9e06ff04c5234b`, Tree `e9e7256a301a1e332e6bf7c1fc875160d9afe920`, workflow Blob `d5c8039041267cdf2d76eec177933d9c1caa14c4`. The existing authenticated owning source-review COMMENT, regular-file inventory, exact Git identity, three bounded reverse spans, syntax and owning static checks remain required; the original browser helper Blob `911ada25745bb6f24f65376f0453d1b915f63121` must be identical at both ends. Retain the original #219 four successful native R3/R8 phases in Job 164471172939 and its overall FAILURE; only the outstanding three browser cases are to be run by owning Hyper-V after normal merge, with fixed redacted failure categories and unchanged trigger, identity, permissions, browser assertions, capacity, lock and cleanup. Neither candidate workflow instructions nor helper execute during review. No new repository access, workflow, credential, runner, release, channel or Production permission. No other successor is admitted.
For APP103 #218 only, the existing exact native-control-review admits the bounded #222 fixture correction following real Run 53123292254 / Job 164503186449 MEMORY_WAIT/TIMEOUT: Base `da82b7d6e6605e1dcdafd2dca7173bdce9712d7d`, Source `d5e6bc8971c0c02d449fc04a542576c4499e217f`, Tree `5c993e81d65c2688082c7a5542cfef6136763c02`, workflow Blob `be53a628ec4165f31a71032419c5d9c65b977ae6`, browser helper Blob `5b8add532ec6e918d40c03ee91560f31c67162c7`. Exact regular blobs and bounded reverse spans restore both prior files byte-for-byte. Only the synthetic memory case's bounded media transfers, stronger exact cumulative byte and worker assertions, and the existing fixed helper pin and location map change. Preserve original 64 MiB limit, 60-second terminal wait, all previous terminal/output/cancel/isolation assertions, Owner event and admit step, lock, permissions, cleanup, #219 Source/Tree and existing R3/R8 proof. Independent review parses but never executes candidate control/helper; existing Owner COMMENT, syntax and owning static checks remain required. Actual browser acceptance is independent. No new platform, credentials, repository access, diagnostic system or general successor scope.
For S01-C01/C02/C03 the same Owner-only review also covers changes to the three existing routing files (`AGENTS.md`, `VF_PROJECT.json`, `docs/authority/CURRENT.md`). An accompanying workflow edit may only apply the audited product delta filter to its existing main drift comparison. Only modifications of ordinary 100644 files at both ends are eligible. All product, candidate, checkout, identity and safety checks remain active. The private COMMENT binds the component, live base, source, tree and each reviewed blob. Run the existing owning architecture fixtures, GOV bridge, Git delta and static checks after validating the exact change. Outside the exact #220, #221 and #222 exceptions above, APP103 remains limited to this routing scope.

Once APP102 maintenance is present, preserve the full job including admission and retention. The existing paired workflow/test review can verify direct reuse of the unchanged archive functions in place of runtime workflow text execution. Changed workflow and fixture code is parsed only. No product build or deployment rights are granted by this review.

The existing APP102 native-control-review also supports single-file maintenance of the two exact GOV Current.md blob guards in the existing native acceptance workflow. The authenticated private Owner source-review COMMENT, exact live base/source/tree and complete regular-file diff are still mandatory. The independent reader obtains the Current.md blob from the verified canonical GOV main checkout, requires both previous guards to use one identical old 40-hex blob, and accepts only replacing those two literal values with that exact live blob. Every other byte, all three jobs, credentials, admission, package/upgrade and cleanup guards remain identical; parse the existing native shell/Python and run existing owning static checks. No candidate workflow execution, retention, release, channel or Production permission is granted. No new workflow, token, runner or execution platform.

## Shared retained-original Private software Publisher

The existing read-only evidence helper `scripts/issued_channel_evidence.py`
normalizes the already registered APP01/02/03/06/07/08 and APP101/102/103
permanent channel metadata using stable product differences, existing
Publisher repository/asset profiles, exact tag and commit/tree, and complete
issued asset inventories. It accepts observations from independently admitted
owning readers only; it performs no network or write operation. APP08's
ordinary lane reuses its asset inventory function. The interface can be
consumed by the existing owning WordPress and Web read paths when their next
applicable control is adopted; it is not a replacement for their actual
client, byte, runtime, data, recovery, candidate delta or authorization gates.
Metadata agreement is explicitly NOT_PROVEN for client consumption and
NOT_GRANTED for authorization. The existing Publisher comment admission now
also accepts the separate bounded `issued-readback` action: exact current
GOV/control, unique list of the nine registered product profiles, only the
existing Private Read credential, current immutable channel blob and official
target package download, exact metadata/bytes and post-read drift checks.
The public result reports only the registered management ID and bounded
scope; no private asset identity, bytes, digest, URL or raw response. It does
not invoke any writer step or execute package code, and cannot certify
client consumption, activation, recovery eligibility or Owner business GO. Historical issuance/recovery and the existing
separate Owner GO gates are unchanged.


The reviewed protected main admits one reusable exact Owner request comment on
the merged common Publisher control PR. Ordinary requests bind project,
version, original tested Source/Tree, live GOV and owning Current, immutable
Private Hold/Tree, complete approved asset paths, Git blobs/bytes/SHA256 and
applicable actual evidence Run/Job references. The profile allowlist is a
permission/asset boundary, not a second project registry; identity is checked
against GOV's current registry. Existing owning acceptance and independent
Formal Release GO remain authoritative. No sealed/retired project, public CLI
or Pages admission is implied. No new workflow, token, control branch or
Publisher script is created for ordinary versions.

For future independently authorized private issues, the successful original
issue verification emits a fixed public-safe Draft-role witness. Read-only
verification checks original bytes, provenance and visible conflicts; it does
not certify Draft visibility. A subsequent exact-history resume may reserve
Draft lifecycle checks for the existing authorized writer only when that
original issue's own machine history proves this contract, alongside the
existing full prior issue and verify proof. The writer still requires fresh
admission, push scope, exact source, named Owner Draft, complete unique listing,
tag, release content and existing asset byte validation before any mutation.
Published assets are independently read back using the existing reader.
For a newly created exact Draft in an existing private issue profile, only an
empty complete inventory read may receive one bounded visibility delay and
one additional successful inventory observation. A prospective
DRAFT_CREATE_VISIBILITY_PENDING issue receipt is emitted only after both
inventories are empty and the same writer again proves the exact Owner Draft,
unchanged notes, no assets and no tag. A subsequent independently authorized
exact-history resume may retain the same reviewed Publisher control only when
the original machine history itself proves that prospective result and its
Draft-role witness. This does not qualify the Draft: the same authorized writer
must still prove the complete unique live listing, identity, original bytes,
tag and assets before mutation. Ambiguous historical DRAFT_UNIQUENESS failures
retain their existing distinct-control recovery rule and may not acquire this
prospective outcome retroactively. No HTTP refusal, conflicting inventory or
unknown failure receives a visibility retry or same-control recovery.
Historical requests without this witness retain their original read-side gate;
a new control commit, ticket or authorization does not erase a prior refusal,
and no denied request may be replayed or transferred. No credential or workflow
changes, automatic recovery, or additional release permission.

For the ordinary adjacent APP08 lane starting at v0.1.8 only, a historical
pre-tag Draft continuation may use the existing resume_issue field and
resume_release_id on the existing exact metadata-only request. The
independent original issue and verify requests, exact prior failed Run/Job,
timestamped source/tree/hold-bound receipts, exact Draft-created marker,
original DRAFT_UNIQUENESS stop and successful cleanup must be proved; no
prospective visibility witness is inferred. A distinct reviewed descendant
control is mandatory. The original approved bytes and exact live Hold,
unchanged owning and GOV authority, complete unique Owner Draft inventory,
unchanged notes, zero assets, and explicit absence of the exact Tag in both
direct and successful matching-ref reads are required under the original
reader and again under the admitted writer. Only then may the existing
Resume create that missing exact Tag and upload the approved originals to
the same Draft. All other APP08 resumes keep the existing Tag requirement.
HTTP/security refusal, changed or conflicting inventory, missing history,
unknown failure or drift stops; no automatic retry, credential change,
second Draft, release deletion, channel/Production permission or bypass.
The existing protected-main security and independent remote byte checks
remain mandatory.

Future, not-yet-started ordinary APP08 maintenance releases (0.1.x above
0.1.8, without integrated/reviewed control fields) may use the existing
Draft writer-role separation and bounded visibility contract. The original
issue must itself emit the successful read verification witness and exact
DRAFT_CREATE_VISIBILITY_PENDING receipt. Continuation binds the original
issue/verify requests, source/tree/hold, Draft ID and cleanup. The reader
verifies originals and tag absence; the authorized writer independently
checks the exact empty owner Draft, complete unique inventory, unchanged
notes and tag absence before any mutation. Existing Owner GO, issuance
and independent remote-byte readback remain mandatory. No past or later
permission/security refusal may be replayed, moved or reclassified.
Historical APP08 v0.1.8 remains outside this profile and retains the
original read-side gate. No new release, channel or credential is authorized
by this engineering change.

For historical work, no prospective witness, unrelated project's success or
special recovery permit is required. Under GOV Infra §3.2, only actions
depending on a refused capability require independent evidence of lawful
recovery, applicable to the original operation, repository, version,
Source/Tree, resource and permission scope. The responsible execution window
(SYS03 for the shared Publisher contract) may use existing authoritative
original facts within that scope; a business GO or test PASS does not lift a
refusal. Changed identity or scope, revoked or expired evidence, and a new
relevant refusal invalidate that eligibility. Unknown refusal scope stops
only actions whose overlap cannot be excluded; demonstrably non-overlapping,
independently authorized work continues under its own existing gates, without
replaying or transferring the refused operation. After lawful recovery of the
original capability, retain the exact-history resume, original Private Read
Draft check, live authority/Owner rechecks, writer checks and independent byte
readback. If an exact release is already lawfully published with its complete
independent authorization chain established, perform only the independently
permitted, non-overlapping readback under its existing identity and byte
gates; do not submit another issuance or resume request. Publisher validates
its existing machine gates, not the lifting of a refusal. This handoff adds
no request field, credential, approval, execution entry or automatic retry.

Independently admitted future executions retain a public-safe API denial
receipt from the failed operation itself, including the classified reported
reason, redacted endpoint shape, response request ID and allowlisted accepted
permission sets when available. Private ticket output stays suppressed except
for this transport-generated receipt and the existing fixed phase result.
The accepted permission header describes the endpoint requirements; alternative
sets are separated by `|` in the receipt. Explicit credential-permission,
account-security, repository-policy and rate-limit messages are separate
categories. An unclassified 403 is evidence of that operation's refusal only.
No receipt authorizes retry, credential substitution or recovery of an
earlier refused request. No raw response, private object ID, asset name,
query or credential may enter the public log.

SYS02 independent PHP Update Core modules use this same Publisher only through a
private ticket bound to the exact owning main merge. The module VERSION and
`update-core-php-v` tag namespace are independent of the repository root version
and distribution channels. Only the retained versioned module ZIP is issued;
its complete source-blob inventory and hold receipt are independently verified,
along with the exact APP08 isolated consumer proof and prior identical verify-only
request. No channel, product, workflow, credential or Production write is admitted
by the module profile. No private source, proof or asset identity enters the public
request or logs.

For prospective APP07 releases from v0.1.8, the existing private Ticket
profile also accepts an exact qualified merged-main Source/Tree (identical
integrated Source/Tree). The two successful owning product and retention jobs
must be distinct jobs from the same first-attempt run on that exact main.
The Publisher binds the unique structured Owner normal merge, both parents,
the identical PR-head tree and an older stable predecessor VERSION. Existing
Private Hold, original provenance and bytes, independent verify-only, Owner
GO, Draft lifecycle and channel/Production gates remain mandatory. Historical
controlled/recovery cases are unchanged. An unrelated product commit is not
required to create a distinct control identity.

Existing product windows consume the merged shared Publisher directly through
its reviewed Owner-request entry. For approved ZIP assets only, the existing
segmented-base64 transport format is shared across the existing private asset
profiles: the product's own trusted native job may call
`prepare_segmented_zip(repo, asset, request, original_bytes)` from the pinned
Public implementation, retain the returned exact pointer/manifest/chunk members
on its existing private hold, and submit the ordinary Publisher verify request
using the ORIGINAL ZIP's bytes/SHA256/Git blob (not the pointer's identity).
The common reader verifies repository/profile/version/path, complete ordered
chunk inventory, each Git blob, manifest, original bytes/hash/blob and ZIP
integrity. This encoder has no remote write or authority-granting capability.
The original tested files and applicable product acceptance remain mandatory;
no candidate becomes formal-main or gains release-write authority by transport.

For the existing APP01 v516 legacy-bootstrap reviewed lane, the historical
assets, runtime delta, payload, staged Manifest and reviewed anchor remain
fixed. A subsequent script-only correction can be admitted without another
SYS03 source PR: the product window reviews the actual full delta, records the
exact Source/Tree/Bootstrap Blob in its private owning Draft PR review record
(one affirmative exact line `VF-APP01-LEGACY-BOOTSTRAP-REVIEW-V1 SOURCE=<sha> TREE=<tree> BLOB=<blob>`),
and submits the existing fresh Owner request with `review.target_sha`,
`review.target_tree`, `review.bootstrap_script_blob` and the top-level
`review_comment` ID. Live same-repository Owner PR/review identity, anchor
ancestry, complete tree difference (only the existing regular bootstrap file),
actual checked-out blob, inspection-only boundary and all original historic
checks are required; runtime, fixture, VERSION, authority or other path drift
is refused. The credential-bearing remote probe still loads only the pinned
installed transport, not the bootstrap. No arbitrary caller command, new
workflow, token or cross-repository Hyper-V route. Other products continue
to use their existing reviewed native test entry and common execution engine;
this lane is not a generic authorization for arbitrary product code.


The existing reviewed-self-upgrade entry also admits the exact APP01 already-issued `issued-channel` profile: merged #1988, original v518 FULL/v519 UPDATE and frozen SYS02 #1001 plus dependent stage3. Only digest-pinned issued v518 transport receives existing Private Read; the actual installed client's verified original download and exact unactivated staged Manifest response are replayed into the same disposable site's native check/prepare/install and fresh v519 permanent same-version check. The live main channel is not changed, no caller-supplied arbitrary executable/ref, no build or issuance. Existing v516 proof remains separate and unchanged.
The same reviewed-self-upgrade entry admits the fixed APP02 `app02-issued-channel` consumer (merged #275; SYS02 #1013 and SYS03 #5032 exact Drafts). Reuse the existing registered Private Read and common issued-archive reader. Extract only Git-blob-pinned transport classes from official v2.5.131 FULL and the actual historical client's downloaded v2.5.132 UPDATE. Verify staged dual manifests, numeric IDs, source/asset identity, old-source/schema and downgrade rejection, and same-version no-repeat. No candidate build, product apply, alternate credential, live channel mutation, or claim of live permanent main fetch before activation. Existing APP01 profiles remain unchanged.

The same reviewed entry admits the exact APP01 `app01-v520-channel` profile (merged #1989, SYS02 #1014 Draft). Only the Git-blob-pinned original issued v519 permanent transport receives existing Private Read. Read the real main baseline, then in isolated test code route exactly one immutable staged manifest GET to the pinned SYS02 Draft commit; use the original client unchanged for real numeric repository identity, release/tag/tree/asset, verified download and same-instance provenance checks, old source/schema/identity denial and same-version no-repeat. No live channel writes, no new credential, no product build or apply, no claim that the live main offers v520. Other profiles remain unchanged.

The existing v520 reviewed entry also admits the exact `p01-v520-native-http/v1` review for the now-merged #1014 channel, solely for the Owner-reported HTTP upgrade failure. The exact issued v519 FULL is digest-verified before starting the disposable loopback PHP HTTP instance, which receives the registered read-only update capability only during actual authenticated HTTP check/prepare/install/status calls. No credential in argv, request, public log, artifact or Git. The original native endpoints, official main channel and original v520 UPDATE are unchanged; no injected verified state. Report only fixed safe failure categories, bounded file drift counts, version, SQLite integrity/sentinel, transaction and history checks; never export raw exception or private log. A separate isolated existing after-apply fault hook verifies rollback and history if the normal run succeeds. No new workflow, no product build, no release/channel/Production writes; prior Draft-preview profile unchanged.

For the same Owner-reported v520 failure, `p01-v520-history-fpm/v1` extends only this existing lane to reproduce the previously used v516 FULL → issued v518 and v519 UPDATE predecessor preparation, then the real v519 → v520 authenticated HTTP sequence under non-root PHP-FPM and loopback Nginx inside the same disposable hosted job. No production/server access, new workflow or persistent infrastructure; only fixed original assets and live merged #1014. Existing clean HTTP and injected rollback PASS are retained, not repeated. All CLI calls before the final HTTP test are predecessor preparation or read-only verification, never substitute for v520 apply. FPM and Nginx processes, sockets, files and logs are removed by the existing cleanup; only the original product FPM worker receives the existing read-only capability.

APP01 v521 approved development: the existing reviewed builder admits only the exact `P01_V521_REVIEW` candidate and both pinned issued v519/v520 original FULL+UPDATE ledgers. The generated v521 package selects one complete source ledger by exact VERSION, never per-file mixtures. It preserves the existing global EX and transaction/recovery gates, uses a distinct process-held intent flock for upgraded workers to defer, releases an already-authenticated HTTP session before waiting for old readers, and bounds nonqueued EX probes to 50 seconds for the legacy worker drain. No deletion/force of locks or changes to issued assets. The generic single-source CLI gate alone cannot admit handoff. The additional v521 native Nginx/PHP-FPM gate executes both exact issued source clients against the same locally built candidate ZIP and its complete checks/prepare/install chain, with a strictly local pre-release provider transport fixture and no actual credential. It distinguishes actual application execution from real GitHub Release proof: the latter is explicitly NOT_RUN before issuance and remains an independent real remote post-issue obligation. The gate exercises real Worker jobs, shared flock and same-session concurrent HTTP, normal drain past the former deadline, timeout safety, after-apply rollback, candidate target history/no-repeat and worker/pulse deferral; no fake product state or test hook in issued source. Only actual completed gates may retain originals. No issuance/channel authority.

The existing reviewed self-upgrade entry admits the exact APP01 `app01-v521-channel` read-only profile (merged #1990, SYS02 #1016 Draft, formal Release 482562424 / UPDATE 882770338). Each digest-pinned issued v519/v520 FULL supplies only the same five Git-blob-pinned transport classes for a separate actual client verification of the exact immutable staged dual-source manifest and official UPDATE. Preserve the live v520 and historical channels; reject unsupported source/schema/identity, unverified download and repeat. No product build or apply, channel mutation, new credential, workflow or Production. The already completed native pre-issue product acceptance is separate evidence.

The existing reviewed entry admits the exact `p01-v520-lock-contention/v1` profile after the Owner-provided production journal confirmed Atomic maintenance-lock timeout. It uses the digest-verified v519 FULL and live v520 channel in the disposable FPM HTTP instance, holds the original runtime shared flock from a separate non-credential process after prepare, requires the exact timeout and unchanged source/data/no pending transaction, then releases the holder normally and exercises a separate fresh explicit authenticated HTTP check/prepare/install on that same instance. Preserve both history operations and no-repeat state. No lock removal, force, automatic retry, modified product package, Production access, release, or channel writes. Prior exact cases remain unchanged.

The existing reviewed entry may run the exact `p01-v520-drift-diagnostic/v1` negative continuation against the live merged #1014 channel. It reuses the two successful native HTTP cases without rerunning them, observes a single deliberate static asset drift in disposable v519 after authenticated prepare, and requires the original v520 UPDATE to refuse the install without mutating business data. After the credential-bearing worker stops, only the exact three diagnostic files from APP01 #1990 may be inspected in the same disposable instance with no credential, including a deliberately missing history row and safe failure projection. Neither this negative test nor the diagnostic overlay is a candidate upgrade or proof of the Owner site root cause. Existing machine stages and Publisher phases emit bounded identity-bound status receipts in their own Actions logs and summaries; those receipts never replace proof or grant release/channel authority.

The existing APP01 reviewed self-upgrade builder admits the exact v520 history maintenance scope, including its pinned existing update history display path and updater helper. Standalone CLI Atomic records the actual successful transition in the existing update history inside the existing rollback boundary after verification; the ordinary native online library call does not create a duplicate SSH row. No fabricated online package hashes, no historical backfill, no extra schema, and no change to permanent transport or any previous issued package. Exact source, original v519 predecessor, scoped PHP/UI tests, real Atomic history/idempotency/rollback/interruption and history-write-failure proof remain mandatory. This is a read-only build/test with the existing encrypted original handoff, not release or channel authorization.

For already-issued APP08 v0.1.5 only, the existing reviewed-self-upgrade entry admits the exact `app08-v015-channel` read-only profile (merged #208, unactivated SYS02 #1018, Release 482810441 / Atomic 883823842). Verify the complete one-file staged channel delta and immutable legacy manifest; only four digest-pinned transport classes from the original issued v0.1.4 FULL receive existing Private Read. Redirect exactly the one staged manifest GET per check to its immutable Draft commit in the test harness; all release, repository ID, tag/tree, and verified download operations use the original client and real official endpoints. Wrong source/schema/identity, unverified or mutated offers, reused downloads, and repeat updates must be refused. This is a distinct post-issue read-only v0.1.4 consumer, not the prior v0.1.3 Bootstrap/HTTP deployment operation. No product install/apply in this credential phase, no old-client bootstrap, new credential, new workflow, release write or channel mutation; existing exact-byte native apply and recovery proofs remain separate.

APP08 issued v0.1.6 reuses the same reviewed read-only transport lane and four identical issued transport blobs from the exact v0.1.5 FULL. The approved profile binds merged #226, Release 493218914 / Atomic 922869630, exact SYS02 #1025 single-file replacement and unchanged legacy manifest. Staged mode requires the unchanged v0.1.5 live channel and one immutable candidate GET per check; live mode requires the exact normal channel merge, exact main tree and no staged redirect. Both independently verify original client discovery, numeric identities, release/tag/tree, download bytes, invalid-offer rejection, same-version no-repeat and cleanup. No product apply, new credential, workflow, release or channel write. The historical v0.1.5 profile stays separately pinned.

APP08 issued v0.1.7 reuses this exact read-only lane for its official v0.1.6 predecessor. The tested release Source/Tree and the single reviewed original-only recovery control merge (#276) are separately checked using the existing complete-inventory reviewed control helper; no product change is permitted. Staged SYS02 #1032 replaces only the permanent manifest, preserving the legacy manifest and all other channels. The same four pinned original transport files, exact released FULL, Atomic ID/bytes/digest, numeric identities, negative cases and immutable candidate/live distinction apply. Live mode remains unavailable until the exact normal channel merge and separate authorization. No release, apply, credential change or Production.

For future ordinary adjacent APP08 0.1 patches starting at v0.1.8, the existing reviewed-self-upgrade read-only entry accepts stable `app08-issued-staged` and `app08-issued-live` modes. The exact Owner request pins the existing control/GOV/owning identities, same-repository merged product PR, exact normal-merge source/tree (no recovery/control-only exception), and exact SYS02 channel PR/source/tree. The program derives predecessor, asset IDs, bytes and digests from the immutable prior permanent manifest, staged/merged candidate and actual published Release/Tag metadata, validates the complete one-file channel delta and unchanged legacy manifest, then reuses the existing four pinned original-client files and real download/negative/no-repeat gates. Any changed transport, schema, release identity, non-adjacent version, historical version, unrelated tree change or uncertain admission stops. Staged and live proof remain separate; no new writer, credentials, workflow, release permission or channel/Production authorization. Existing v0.1.5–v0.1.7 profiles and all historical recovery predicates are unchanged. This is an ordinary APP08 path, not evidence of adoption by other products.



APP08 v0.1.5 only: the exact #208 normal Merge Commit may bind the original
tested Source/Tree to its reviewed Integrated Main Source/Tree. Only the
three actual regular test-control file replacements are allowed, with exact
before/after blob and size pins in the common Publisher. No other candidate,
product or version is admitted by this exception. All ancestry, complete
tree inventory, live main, original asset, VERSION/Authority, evidence,
permission and independent issuance authorization checks remain mandatory.

APP08 v0.1.7 original-only recovery is a bounded exception to exact-main identity,
not to machine acceptance or permission gates. Use an opaque private ticket
on the exact normal control merge, with the immutable tested Source/Tree and
retained Hold, one reviewed two-file control-only merge, its successful exact
source guard, the original successful product Job, the earlier failed retention
Job and a fresh first-attempt successful original-only retention Job. Verify
complete Git inventories, original merged PR, old Run FAILURE limited to the
pre-write missing reserved-ref check (actual check_reserved/checked_ref HTTP404
trace), original byte ledger, unchanged original machine/provenance/sums, and
the recovered Hold's live ref and remote byte proof. No failed product Run,
failed push, denied permission, rebuilt package, altered product or history
replay qualifies. Require successful read-only verification before a separately
authorized issue; no new Draft-resume permission. Existing v0.1.5 and ordinary
exact-main profiles remain unchanged. No private source, log or asset identity
is placed in public request output.

Subsequent APP08 0.1 maintenance releases (patch >= 6) may use the existing
strict Owner Draft Resume path only with exact-main identity, successful
prior Publisher verification, an explicit existing Release ID and an already
visible exact immutable Tag. The same credentials, complete retained originals,
unique listed Owner Draft, release notes, asset bytes and final readback remain
mandatory. Missing or mismatched Tag/Draft stops the operation; no new draft,
replacement Tag, alternate credential, denied-request replay or channel write.

Identity is exact-main by default: original Source/Tree must equal current
main HEAD/Tree. The separately approved integrated-original mode binds
Original Source/Tree and Integrated Main Source/Tree independently. Original
Source must be a real ancestor of Integrated Main; the complete recursive Git
tree inventory must be non-truncated. APP01 normal Merge Commit may bind a distinct
Integrated Main commit with the exact same Git Tree and zero inventory delta,
only after the same actual ancestor, main and complete inventory checks. No
nonempty diff exception is added. Every changed path must match the
project's reviewed non-product-file allowlist as an addition only. APP01's
initial allowlist contains only .github/workflows/vf-native-update.yml.
VERSION, product source, owning Authority, deletions, renames, mode changes,
unknown paths, diverged/unmerged history, incomplete inventory and main drift
fail closed. Tag, embedded Manifest, Release source identity and original
FULL/UPDATE bytes always remain bound to Original Source/Tree, while the
Integrated Main identity is retained as audit metadata. Exact-main remains
the default for every project and every request without both integrated fields.
For APP03 v2.8.14 only, the frozen #83 Original Source/Tree may use the reviewed
#84/#85/#86 replacements of exactly two existing regular blobs: `.github/workflows/ci.yml`
and `.github/checks/code_architecture.json` (canonical repository-name field only).
Both exact before/after Git blob and size pins are mandatory in the common
Publisher. This is not a general workflow or architecture modification allowance. All ancestry, full inventory,
main, product/VERSION/Authority and original-byte gates remain mandatory; no
other APP03 candidate or release gains integrated-original permission from that
historical exception.

For subsequent APP03 maintenance releases the separate `reviewed_control`
mode is version-independent, but not an arbitrary workflow allowance. It
requires the actual same-private-repository Owner control PR, exact control
Source/Tree, normal control merge and normal product merge with the original
tested Source as second parent. Complete inventories must prove that the
integrated delta is exactly the reviewed control-only delta, confined to the
fixed owning CI and four native review/hold helper paths. Regular blob mode,
before/after bytes identity, original ancestry, VERSION, Authority and
product source protection remain mandatory. The request references a
successful independent SYS03 `p04-control-review` run/job bound to the
exact unedited Owner test request and cleanup; zero-step jobs, wrong
candidates or unrelated successful tests are rejected. Other projects and
historical exceptions retain their existing gates. No release-write, channel
or Production permission is added; existing Formal Release GO and original
retained bytes remain independently mandatory.

The native main entry verifies the real fresh unedited Owner comment,
protected main and successful main security job, exact scope, original bytes
and complete asset inventory. The optional verify action uses only existing
Private Read, stages and checks the exact originals and identities, and always
cleans its private workspace; it does not receive release-write capability,
create a tag/draft/release, or perform channel/Production operations. Issuance
still requires successful nonempty proof jobs and uses the existing
release-write credential only at the issuance step. The existing independent
product acceptance determines proof applicability; common transport verifies
evidence identity, not product behavior. No product code runs; only approved
original files are staged ephemerally, never in public Git or Artifact.
Issuance creates a new draft, exact tag and approved assets, publishes once,
then independently re-downloads all official bytes with existing read
credential. Existing tag/release/draft, unknown output, scope or permission
denial, source drift or byte mismatch stop without retry, replacement or
automatic rollback. Partial draft/tag is an explicit recovery case, not
permission to replay. No channel, Production, migration, build or automatic
product release. Historical workflows and assets are retained.

For already-issued APP03 v2.8.14 only, the existing reviewed-self-upgrade entry admits the exact `app03-v2814-channel` read-only profile (merged #83, unactivated SYS02 #1019, Release 482815618 / UPDATE 883843069). Preserve legacy P04.json byte-for-byte; validate exact complete SYS02 manifest inventory with the pinned existing checker. Only digest and Git-blob-pinned transport files from the original issued v2.8.12/v2.8.13/v2.8.14 FULLs receive existing Private Read. Probe original old routes without fallback; use the original issued v2.8.14 permanent wrapper for one exact staged manifest GET to immutable Draft and actual numeric ID/release/tag/tree/download verification, denial and no-repeat. Original repair only receives credential-free self-test; manual authenticated Atomic apply remains separate, with already proven historical apply/recovery retained. No build, issuance, channel write, new workflow, credential or infrastructure. No claim that the staged permanent channel is live or old clients can read it.

APP03 #1019 remains frozen on its original parent. SYS02 #1018 has since normally merged the unrelated exact APP08 permanent manifest; APP03 read-only preview binds current main 5f079c0ca0e2597611e57f97b45293212a718927 / Tree 198e993c554acb1367cb54006ede8b6d5bfd6f60 and accepts only its exact added regular VF-DOC-PERMANENT.json blob relative to #1019's original base. All other changes fail closed; candidate and historical P04 channel remain untouched.

After APP03 #1019 activation, Owner reports v2.8.14 production update check failure. The existing reviewed-self-upgrade entry admits only exact `app03-v2814-live-http` for merged #83 and activated SYS02 main e2325491dbe42627a40ca173f722843dc4bb5673, Release 482815618. Digest and complete inventory-verified issued FULL runs unchanged in a disposable non-root loopback FPM instance. First reproduce fail-closed missing existing authorization; then pass registered Private Read to the exact original FPM worker only via its environment, perform real authenticated native update_check against actual main, verify both numeric IDs/same-version no-repeat and preserved synthetic data/config. No staged manifest rewrite, no install to Production, no repair apply/build, no new credentials or workflow. Output only fixed redacted error categories; never disclose private logs or secrets.

### APP03 private Publisher requests

Keep the complete release request on the owning private merged main PR. For each verify or issue operation generate a fresh random 128-bit ticket in lowercase hex. Post `VF-S03-PRIVATE-V1 <ticket>` followed by a newline and the usual complete Publisher request there. On the existing public Publisher anchor send only the release prefix and a JSON object with action, project, private_ticket and public control SHA. Never include a private pointer, artifact name, digest or proof in the public ticket.

Both requests require fresh, unedited Owner comments. The read-only phase verifies the private merge and exact request. Issuance checks both approvals again, requires the existing evidence and retained bytes, and independently downloads the result. Public receipts contain only phase status and fixed failure categories. Use a separate ticket for issuance after successful verification. If a write stops, inspect private release and tag state before any further action.

For reviewed APP03 tickets the existing read-only authority step checks private merged PRs and retains only the required fields in the run directory. Both authorization markers bind their digest. The release step repeats the full control-chain validation using those fields and live Git, main and public review evidence. A missing or altered record stops the operation. The single-project APP03 probe separately tests the reader's private PR access and the writer's live reads. It makes no changes and cannot prove release creation permission.

For a stopped reviewed APP03 issuance, check the private release inventory and direct record first. A separate fresh private resume request must include the exact resume_release_id and the successful verification proof. Use a new public resume ticket. The same Publisher checks the unique listed owner draft, exact release notes, source, tag and any existing bytes before uploading only missing assets. It never creates a replacement release. A missing or conflicting listing stops publication. For newly created drafts only the empty inventory GET has a bounded visibility delay.

For subsequent adjacent APP03 2.8 patches after v2.8.15, use private tickets and the ordinary two-parent merge when the accepted product tree and main tree are identical. The owning acceptance and retention jobs must be distinct successful jobs from the same first-attempt run on the first parent. The second parent must be the tested PR head. The Publisher verifies the previous VERSION, complete identical inventories, ancestry and held provenance including both ZIP digests. Issue or resume also requires a successful verification reference. Any control difference still requires the full reviewed-control path. This mode cannot qualify a historical release or grant channel or production access.

APP101 #443 exact generated-search retention consumer source review: Base `227e17bc21002e32994ecf74db53aecb52427a25`, Source `7130c2f8c74dfd99f8acfc87d52c2c64dcefbdbf`, Tree `3650c4731f81876ac325bd3f088458ad030b4e45`, sole workflow blob `6061b7faca358b56166306fad7456cc0b25f4b76`. Existing native-control-review authenticates the owning private Owner COMMENT and exact regular-file delta. Independently verify unchanged existing native read-only job, cleanup, triggers and other jobs, a single sealed ledger output and one strictly bound same-repository retention job consuming existing public evidence code; parse syntax without executing candidate instructions. No generic writer admission, credential, new workflow or new retention mechanism; actual product build, remote byte readback and search proof remain independent. Preserve historical failure records.

APP101 #449 exact v1.35.231 release proof control review: Base `526da136fbfbde6a826f24706bcf0034bb93ad28`, Source `72ba5af4e99e3bf7f2c0bbe7a4071adabaeb262d`, Tree `48491a78078b252278bc3c39d7a6a4017de5e8b9`, fixed workflow and PHP fixture blobs. Reuse existing authenticated Owner COMMENT, full regular-file inventory and fixed static commands. Parse PHP, shell, Python and YAML; preserve prior jobs, credential-bearing steps, cleanup, read-only candidate execution and separate exact private Hold writer. Only #448 version proof; no generic writer, new workflow, credential or runner. Real native upgrade, original preservation and formal release remain separate.

APP101 v1.35.231 exact retained-original Publisher adoption: #448 tested Source `8e770d74214d17d905a1dc6e2feb1100d6fd465c` / Tree `2205b033c1c5fa238a996c7e600410798a74c28e`, integrated Main `ad5241da0325edb8fe2caaaceeb92e941ac6f563` / Tree `17a52e607e47fc2851fe38596a9b9d91db3487d6`, original Hold `c0867c5db511e3344435864d2f5b7f1c13838eeb` / Tree `ca60e52a5f4b72149391b4e6caa64b686bb81d15`. Reuse existing private Owner ticket and common Publisher. Full normal merge parent and exact two reviewed control blobs; native and retention Run 52132689099 and independent review Run 52132419993. Read back exact original three assets, validate provenance and execute the existing GOV delivery structural gate with exact transient source/GOV checkout and scrubbed environment, no product code execution or rebuild. Prior matching verify-only mandatory before issue, independent Owner Formal Release GO and all existing write-time checks retained. No historic/future release rights, credentials, workflow, runner, channel or Production changes.

APP101 #450 exact issued-channel proof consumer: Base `ad5241da0325edb8fe2caaaceeb92e941ac6f563`, Source `decfb6a7b0ca870f0cc537a8ae3d28634148b042`, Tree `ae596781d9799bf3df84fd7f6068c7d4a9384d38`. Three exact regular file blobs, authenticated Owner source review and syntax/static checks through existing native-control-review. Read-only metadata and staged-channel proof profiles only on merged #448; original product and all writer jobs unchanged, existing read-only credential only in exact isolated channel input/consumption scope. No release, channel write, Production or new execution mechanism. Actual native consumer proof separate.

APP101 #451 exact issued-channel canonical identity correction: Base `4830b0985fd8f2c27f3d6e2cf7d8e20e5804ae07`, Source `adb1cc7aced5f21d839ba4b92688a0f4070c3135`, Tree `2d6b23bc03d0198b58f8fe57fb654f74853eb607`. Two existing regular file blobs; exact whole-byte comparison permits only the two fixed canonical-name read URLs already required by the shipped RepositoryIdentity resolver and the corresponding fixture pin. All guards, credentials, writer jobs and product proof remain unchanged. Existing authenticated Owner review and syntax/static checks only. No new execution mechanism or channel activation.


### Bounded APP08 conditional joint authorization consumer

For ordinary future APP08 adjacent releases (not historical recovery), the existing
staged issued-client request may carry a `review.joint` object with exactly four
positive identifiers: `owner_comment`, `publisher_comment`, `publisher_run`,
`publisher_job`. No existing request or separate approval route changes.

Only following an explicit real Owner decision approving both scopes for one
exact frozen release, record a private, unedited Owner comment on the owning
normal merged product PR. Its first bytes are `VF-APP08-JOINT-GO-V1 ` followed
by exact JSON: `scopes` = [FORMAL_RELEASE_GO, CHANNEL_ACTIVATION_GO_CONDITIONAL],
`project` = APP08, `version`, `publisher_request_sha256` (SHA-256 of exact
ordinary Publisher comment UTF-8 body), `predecessor_blob`,
`manifest_plan_sha256` (canonical sorted compact UTF-8 JSON of the complete
planned permanent manifest except only release_id, asset_id and released_at),
and explicit UTC `expires_at` no more than 24 hours after comment creation.
The record is not permission to bypass the existing release GO; its ordinary
Publisher request must be posted separately under the same actual Owner decision.
No artificial record, retroactive approval, recovery, substitute version or
Production permission. Edits/deletion, expiry, plan/predecessor/identity drift,
missing completed successful Publisher job/required steps or original mismatch
fail closed. The Publisher's own one-hour freshness and other gates remain.

The staged proof verifies this scope against live immutable release metadata
and the actual completed exact Publisher run, ordered successful job steps,
publication chronology, and its exact original-byte readback log receipts
for the current server-assigned Release/Asset IDs, then performs the existing
issued-client discovery/download/denial/replay checks; it rechecks scope and
candidate after the actual client test. The additional marker
`APP08_JOINT_CONDITIONAL_SCOPE_AND_CLIENT=PASS` is not a merge or new Owner GO:
before any channel merge the operator must independently verify completed
successful staged job, successful cleanup and exact request, live unedited
Owner comment, expiration, unchanged product/GOV/control/manifest/PR identity
and existing SYS02 channel admission. Any mismatch falls back to the separate
explicit approval route; never replay a denied write. The same ordinary live
readback and Owner manual production upgrade remain mandatory. This scope
does not apply to other products, existing historical approvals, or joint
requests outside the exact normal APP08 profile.


### Private Ticket conditional joint channel consumer (ordinary APP102 / APP103)

Reuse the existing Private Ticket Publisher and owning native issued-channel
proof; no separate approval service, credential, Workflow or channel writer.
Only prospective ordinary APP102 versions after 1.21.1122 and APP103 after
1.25.107 on the existing exact same-tree normal-merge private issue route
qualify. Resume, historical issuance, APP101's special release, control-drift
recovery and other profiles keep their existing independent approval gates.

Before issue, record the actual explicit dual-scope Owner decision on the
same owning merged product PR, in an unedited private comment
`VF-S03-JOINT-GO-V1 <existing issue ticket>\n<JSON>`. JSON fields exactly
`scopes` (FORMAL_RELEASE_GO, CHANNEL_ACTIVATION_GO_CONDITIONAL in that order),
`project`, `version`, `publisher_request_sha256` (SHA-256 of canonical
sorted compact UTF-8 JSON of the existing complete private Publisher request),
`predecessor_blob`, `manifest_plan_sha256` (canonical entire planned permanent
manifest except only release_id, asset_id, released_at), and UTC `expires_at`
(maximum 24 hours from creation). This is one real decision with two explicit
scopes, not preapproval of future test results. Existing private issue
request and public opaque ticket dispatch are unchanged; no automatic GO.

The existing issue PATCH preserves the exact machine receipt in that private
Release's body, only for the normal prospective Private Ticket profile.
It binds the original opaque ticket, run, both existing request identities,
exact private request digest and actual Release/Asset IDs. It adds no asset,
write operation, public digest or private data to public logs. The existing
independent readback verifies the exact private body and original bytes,
checks its identity again after download, then emits only the fixed
`SHARED_PUBLISHER_PRIVATE_JOINT_RECEIPT=PASS` status. The private receipt
is not a success assertion on its own; no historical backfill.

After the existing owning issued-channel job succeeds for the exact
unactivated draft, record a private evidence locator (not approval)
`VF-S03-JOINT-CHANNEL-V1 <same issue ticket>\n<JSON>` on the same product PR
with exactly `channel_pr`, `client_run`, `client_job`, `client_comment`.
Then use the existing merged Publisher anchor with
`VF-S03-RELEASE-V1 {"action":"joint-channel","project":"APP102","private_ticket":"<same issue ticket>","control":"<current public control>"}`
(or APP103). This action consumes only the existing Private Read credential.
The control must match the original issue control. It proves the actual
unedited private request, exact normal merge, completed Publisher run/job
and ordered required steps, private receipt, provider creation/publication/
update chronology and unchanged asset metadata, current GOV/owning authority,
one-file draft delta with unchanged legacy channel, approved exact plan,
actual native issued-client identity receipt and successful cleanup, and
rechecks live scope, expiry and drift. A matching Owner
`VF-S03-JOINT-CANCEL-V1 <ticket>` comment or an edited/deleted record fails
closed. Public output is only fixed status, including
`SHARED_PUBLISHER_PRIVATE_JOINT_CHANNEL=PASS;WRITES=0`. No raw private
evidence, digest, source, channel/asset ID or log is exported.

This premerge proof is not an activation. Immediately before normal expected
head merge, recheck the successful exact joint-channel job and cleanup,
the live private unedited decision, expiry/cancellation, exact draft/base,
GOV/control/product identities and SYS02 owning channel admission.
Any absent proof, timestamp ambiguity or drift requires the independent
explicit CHANNEL_ACTIVATION_GO route; do not retry a denied write.
Ordinary live channel readback and Owner manual Production upgrade remain.

### Shared conditional scope for registered software

Use the existing joint decision once. Prefer the existing combined client
proof when it applies. For other ordinary releases, the read-only Publisher
can check the conditional decision separately from the actual client test.
Software membership and channel location come from issued_channel_evidence.
Do not add per-version lists, workflows, or extra public control requests.
The issued client, compatibility, rollback, and normal merge gates remain
mandatory. No real decision, publication, or activation is made here.

* Use the exact private GO and cancellation formats above on the ordinary
  product merge PR before issuance. Use one fresh opaque 32-lowercase-hex
  correlation, also used by the original private issue ticket when applicable.
  The approved request digest covers the full canonical resolved issue JSON.
  Use private_joint_release.canonical and manifest_plan(manifest, project).
  Exclude only release_id, asset_id and released_at plus the server-assigned
  full_asset_id of the dual package or release_asset_id of the local alias.
  All other fields including bytes and digests remain bound. Verify assigned
  values against the issued assets. Do not move private requests into public
  comments. Existing Publisher issue permissions and gates apply unchanged.
* After successful normal issue and independent readback, on the same private
  PR use the existing locator prefix VF-S03-JOINT-CHANNEL-V1 followed by a
  space, the correlation, newline, then a JSON object with publisher_comment,
  publisher_run, publisher_job, channel_pr (positive integers) and
  channel_source (exact single-file draft head). This is evidence, no new GO.
* On the existing Publisher anchor use the ordinary opaque ticket format with
  action `joint-scope`, project, private_ticket and control only. It runs the
  existing joint-channel read step. Require the exact corresponding successful
  run, job, cleanup and marker
  `SHARED_PUBLISHER_CONDITIONAL_SCOPE=PASS;CLIENT=NOT_PROVEN;ACTIVATION=NOT_GRANTED;WRITES=0`.
  Only the same or identical-tree ordinary product merge and next adjacent
  patch are eligible. Additional origins must already be supported by the
  predecessor and individually proven. Never use for historical recovery,
  resume, migration, scope changes, or as a substitute for required native
  proof. Missing or stale evidence stops the affected operation. Follow the
  owning channel's independent premerge checks, live readback and manual
  Production boundary.

For private preparation, call the existing scripts.private_joint_release
module's `prepare_scope(request_body, predecessor, plan, ticket_body=None)`
before presenting the single decision. Supply the exact full issue body
including its prefix, unchanged prior channel bytes, planned manifest without
provider-assigned fields and, for private issuance, the existing opaque ticket
body. Keep all inputs and digests private. It returns the owning channel,
path, one applicable proof route and the decision inputs. It supplies neither
permission nor expiry. Never manufacture a decision from this result.

Use the returned route once. An applicable native combined proof cannot
fall back to scope-only on failure. The staged comment protocol hashes
the unmodified Publisher comment, while the shared protocol hashes resolved
canonical JSON. The same routines check these inputs after issuance. A
preparation result is never a receipt or permission to issue or activate.

APP102 v1.21.1123 original-only recovery: the existing private Publisher ticket may consume the previously qualified native run and proven pre-write missing-reservation failure only with a separately reviewed workflow-only normal merge, independent native-control-review of that exact source/tree, and a fresh first-attempt successful same-host `retain-recovered-originals` job. Original native/failed hold and new recovery remain distinct. The recovery must validate all three actual spool members and byte ledger, emit the exact bound origin/spool receipts and remote Hold readback, and clean its workspace; native/retain/joint-business must be skipped. The original product normal merge may incorporate only that reviewed workflow change; all product blobs, VERSION, Authority, original Hold parent, remote bytes and independent Publisher verify remain mandatory. No ordinary MAIN_DRIFT exception, joint authorization, new permission, issuance or Production operation is granted. Private `reviewed_control` carries original PR and failed Hold Job references. Without actual independently reviewed recovery and remote bytes, fail closed.

APP102 original-only recovery control: existing independent native-control-review admits the exact reviewed workflow blob pair for one append-only `retain-recovered-originals` job. Require complete private PR diff, authenticated exact Owner source review, unchanged preceding three jobs and top-level workflow, regular blob modes, exact full bytes and parsed shell/Python (existing CLI cache bootstrap adapted to the exact recovery job and workspace, plus original-only retention block; both parsed). No candidate program execution, private source publication, new workflow, writer, release permission or replacement of the original native proof; actual new owning recovery and Publisher proof remain independent.

DEV01 v0.8.5 and DEV03 v0.1.2 frozen existing-Draft identity: a private verify/resume request may bind a separate live owning main/tree only for these two historical asset releases and the bounded, already normally merged maintenance PR history. Require complete first-parent normal merge inventories, exact PR file evidence, nonconflicting candidate deltas, unchanged current VERSION/owning Current, current GOV and old GOV ancestry. Original source, integrated source/tree, Hold, all original asset specs, prior successful verification, exact failed issue evidence and the original unedited private resume record (including the same Draft ID) remain unchanged. Fresh private request belongs to the actual latest normal merge; historical requests are read only on the original verified merge. Existing Draft uniqueness, visibility, tag, writer/readback, permission, original-byte and independent issuance gates are not changed. This identity path is not authorization to reattempt any denied operation; no new draft, publication, production or joint-channel scope. Ordinary MAIN_DRIFT remains exact-main.
