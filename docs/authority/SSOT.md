# system-runner-public · Current Engineering SSOT

> 状态：`CURRENT / PUBLIC-SAFE MACHINE EVIDENCE INFRASTRUCTURE`  
> Rebaseline：2026-08-19

## 1. Truth Precedence

```text
Governance / Infrastructure Contract
→ main Workflow / Harness Source
→ GitHub Actions Run / Job / Artifact metadata
→ public-safe Evidence
→ README / historical trigger / temporary PR
```

Temporary PR、Request、Trigger 或历史 Sandbox 不得成为 Current Infrastructure Authority。

## 2. Runtime Model

```text
Private/Public Source Authority
→ exact Commit / Ref
→ GitHub Hosted Runner ephemeral VM
→ test environment provision
→ Machine Verification
→ sanitize / summarize
→ public-safe Evidence / Artifact
→ runner cleanup
```

本仓不保存被测试产品的 Canonical Source。

## 3. Public-safe Evidence Contract

Public Evidence 可包含：

- Repository / Project public identity；
- Exact Commit SHA / Tree SHA；
- Run / Job / Artifact ID；
- file count / bytes / SHA-256；
- PASS / FAIL / DEFERRED / BLOCKED 分类；
- Synthetic Fixture；
- 脱敏测试日志摘要。

不得包含：Private Source contents、PRIVATE_DATA、真实数据库、Secret Value、Session/Cookie、管理员密码、Production Backup 或任何不可公开文件副本。

## 4. Artifact Contract

Artifact 在生成前必须判断 `PUBLIC_SAFE`。若 Artifact 包含私有源码或 PRIVATE_DATA，应转入 `core-free-runner-private` 或只输出 metadata / digest；不得因为 Repository 本身 Public 就默认 Artifact 可公开。

## 5. Workflow Lifecycle

两类 Workflow：

```text
REUSABLE HARNESS
  -> 经过正式复用裁决后进入 main

ONE-OFF PROJECT WORKFLOW
  -> temporary branch / PR
  -> run
  -> record evidence
  -> close without merge
```

一次性 Workflow 失败可修复/重跑，但不能为了“留下证据”把临时代码永久合入 main。

### 5.0 One-off Lane closure

一次性 Runner Lane 在证据读回并完成 PASS / FAIL / BLOCKED 分类后，如果没有待执行的 rerun、OWNER decision 或下游 Gate，则必须在**同一任务链**关闭临时 PR：

```text
Machine result
→ evidence readback
→ classification
→ close temporary PR without merge
→ retain closed PR / Run / branch history for provenance
```

固定：

```text
Runner finished != Lane closed
OPEN temporary PR != evidence archive
closed PR = normal provenance
branch deletion = separate destructive cleanup / not implied
```

不得把“以后可能还会用到”作为长期保持 OPEN 的默认理由；真正需要复用的能力应按 Reusable Harness Main Adoption 单独裁决。

### 5.1 Repeated Lane Identity

同一 Candidate / Formal Release / Discovery 形状跨版本重复使用时，Version、Source SHA/Tree、from_versions 等动态 identity 必须优先收敛为一次性 Lane spec，而不是散落在 Workflow 多处手工替换。Current helper：`scripts/ephemeral_lane_spec.py`。最终生成/修改后的 Workflow 在触发 Runner 前必须再执行 `audit-rendered`；该 preflight 只审计 target-owned identity，不会把仍合法存在于 `source_versions` 的上一版本误判为残留。

固定边界：

\`\`\`text
single lane spec = dynamic execution input, not Current Truth Store
reusable renderer/helper = allowed in main after reuse decision
project-specific test/release logic = may remain temporary
Secret Value = never stored in lane spec
rendered one-off workflow = still CLOSE WITHOUT MERGE by default
\`\`\`

目标是减少复制版本 Workflow、旧版本残留、Harness 假失败与 Agent token 消耗，同时不建立新的 Runtime / Runner / Release 平台。


Current shared worktree helper：`scripts/ephemeral_lane_worktree.py`。

```text
verify
  -> lane spec binds target SHA / Tree / Version to the checked-out worktree
  -> dirty exact-source checkout fails closed by default

run-isolated
  -> execute mutation-prone regression inside a disposable detached Git worktree
  -> original exact-source checkout must remain byte/status unchanged
  -> isolated setup/cleanup failure = HARNESS_ISOLATION_FAILURE
  -> test command nonzero = UNRESOLVED_TEST_FAILURE
  -> must classify further as PRODUCT / CONTRACT / HARNESS / ENVIRONMENT before assigning ownership
```

固定：`UNRESOLVED_TEST_FAILURE != Product FAIL`。Canonical regression、fixture-heavy test、build/test steps that may create runtime files SHOULD use isolated execution before formal artifact construction, so test-generated files cannot leak into release bytes.

## 5.2 Gate Ownership Isolation

基础设施 Gate 只执行自己拥有的检查域，禁止用全目录 test discovery 把无关模块失败传播成当前 Gate FAIL。

```text
Trigger Scope Gate -> trigger scope + estate safety only
Workflow Archive Gate -> archive integrity + active/archive collision only
Current Self Test -> current runner allocation / provenance / current shared helpers
```

真实共享安全合同可以被多个 Gate 显式调用；普通测试模块不得因为目录位置被机械耦合进所有 Gate。

## 5.3 Release-capable Trigger Boundary

含 `VF_RELEASE_WRITE_TOKEN` / `gh release create` 等正式 Release 写能力的 Workflow 不得以“任意分支 push + 仅 paths 过滤”作为触发边界。

```text
release-capable + push -> dedicated branches REQUIRED
historical exact-version release workflow -> workflow_dispatch preferred
workflow maintenance != release authorization
path match alone != formal release gate
```

该规则只约束触发边界，不把 Merge / Release / Distribution / Production 合并为一个阶段。

## 6. Failure Semantics

```text
Machine PASS  = Independent evidence only
DEFERRED      != PASS
UNKNOWN       != PASS
Runner Failure != Product Failure
Billing / Permission / Route Failure != Product Failure
```

失败必须先分类 Product / Infrastructure / Credential / Routing / Test Harness / Environment。

### 6.1 Private GitHub-hosted allocation block fingerprint

当私有 VF 仓 native CI 的 Job 在任何 step 执行前失败时，不允许凭红色状态直接归因到产品代码。以下组合属于稳定的基础设施指纹：

```text
repository.private = true
workflow run = created
job.conclusion = failure
job.runner_name = null / missing
job.steps = []
registered Public Runner = allocation healthy in the same operating window
```

满足时使用：

```text
BLOCKED_INFRA_PRIVATE_HOSTED
```

Routing：

```text
classify once
→ do not repeatedly rerun the same empty native job
→ do not edit product workflow solely to chase a green native check
→ if independent Machine Proof is still required:
   route exact source to system-runner-public
   using transient private checkout + registered Runtime Secret
→ preserve Public-safe evidence only
```

该分类只证明“GitHub-hosted private execution 未获得可执行 Runner”，不证明具体账户原因。Actions included minutes、budget、payment method、account policy 或其它 provider-side原因必须有独立账户级证据后才可命名；否则保持 `NOT_PROVEN`。

## 7. Secret / Credential Contract

Credential 只通过 Actions Secrets / Runtime 注入。日志必须脱敏；任何 checkout URL、curl header、API response 或 exception 不得回显 Secret Value。

## 8. Branch / Sandbox Contract

`main` = 当前公共 Runner 基础设施。`develop` / temporary branches 可保留 sandbox / pilot；它们不是 Production-like branch，也不要求与 main 机械一致。

历史 `sandbox/*`、`requests/*`、trigger 文件是执行 Provenance，不自动成为 Current Contract。

## 9. Current Gate

```text
PUBLIC RUNNER ROLE: CURRENT
PUBLIC/PRIVATE DATA BOUNDARY: LOCKED
PUBLIC EVIDENCE PRIVACY: REQUIRED
TEMP PR CLOSE-NO-MERGE DEFAULT: LOCKED
THIRD TEST SPACE: NOT REQUIRED / NOT ALLOWED BY DEFAULT
PRODUCT RUNTIME CHANGE BY REBASELINE: 0
```
