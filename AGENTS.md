# system-runner-public · Agent Bootstrap

## GOV-DOC Infrastructure Entry · MUST

VF/Kewaro 工程任务先 live-read [CURRENT.md](https://github.com/llhzx2018/gov-doc/blob/main/CURRENT.md) 及其 Current Runtime Entry，再核对本仓 `main/AGENTS.md`、owning Current 与 exact working source。执行 `GOV_DOC_LIVE_READ_RECEIPT_REQUIRED`：实际读过正文后输出完整 VF TASK HEADER 与一条读取依据；未验证先自动恢复，仍失败则 `RECOVERY_REQUIRED`。

需要 Machine Proof、CI/权限阻断或准备交给 OWNER 处理时，按 [Shared Infra §3.2](https://github.com/llhzx2018/gov-doc/blob/main/governance/agent/VF_AGENT_INFRA_AUTHORITY.md) 发现并验证已登记路线。共享规则只在 GOV-DOC 维护；本仓保留专用 Guard，普通任务不自动启动 Runner / Durable / Release / Production。


`system-runner-public` 是 VF 固定的 **Public-safe GitHub Hosted Runner + Evidence 基础设施**，不是产品仓、Release 仓或私人数据仓。

## P07 公共 SSH 安装／升级唯一入口 · MUST（OWNER 2026-11-19）

本仓的**唯一对外指令**见 [P07 公开匿名分发合同](docs/authority/P07_PUBLIC_INSTALL_CONTRACT.md)：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/main/installers/p07-toolbox.sh)
```

面向任何使用者，包括 Owner 手动试用，一律不要求 GitHub 登录、`gh auth`、Git Token、访问私有仓、git clone 或手工搬运 ZIP；技术上内部用 GitHub Release/ZIP 是开发与分发实现细节，不得加到使用者操作流程里。公共工具箱五模块升级及文件校验独立，脚本只能锁定真实已公开且经批准的正式资产；新候选尚未公开就明确 `NOT_PUBLISHED`，不造第二个“试用一键入口”。发布 PR 必须通过 `scripts/check_p07_public_install_contract.py`、`tests/test_p07_public_install_contract.py` 以及原发布/升级/恢复与安全门禁，静态检查不替代真实机器和 Owner 现场验收。默认不修改主 Toolbox、生产、CP2、DNS 或迁移。 

## P07 公共工具箱终端 UX V3 · 专属硬要求（OWNER 2026-11-13）

修改本仓 P07 单一公共工具箱及 P07-M01 网络代理节点（V2Ray）、P07-M02 服务器性能检测（VPS 验机）、P07-M03 网站与数据、P07-M04 服务器维护与安全、P07-M05 新服务器初始化相关的用户可见 SSH 菜单/输出时，必须先读 [《P07 Public Terminal UX Adoption》](docs/authority/P07_TERMINAL_UX_ADOPTION.md)，并追溯 P07 产品仓唯一 [企业级 UX V3 Authority](https://github.com/llhzx2018/vf-server-ops/blob/main/docs/authority/P07_TERMINAL_UX_STANDARD_V3.md)。改动有用户提示/菜单/确认/进度时必须附七场景 UX 审查+具名正反测试；`scripts/check_p07_public_terminal_ux.py` 和现有公共 Actions 的 PR Gate 必须 PASS。非 UI 的哈希/版本变化不额外触发 UX 证据；UX Gate 不授权自动更新其它模块、正式发行或 Production。这是仅用于 **P07 自有公共入口** 的指针，不改变其它 Runner/产品的 Authority。

## 1. Authority First

进入本仓任务时默认只读：

```text
1. docs/authority/CURRENT.md
2. 与当前 bounded task 直接相关的 workflow / harness / script
3. 当前任务对应的 Run / Job / Artifact / Evidence（需要时）
```

禁止机械预载：

- `README.md`；
- 整个 `.github/workflows/`；
- 全部 Harness；
- 历史 branch / PR / Run / Artifact；
- Private Runner 内容；
- Credential inventory。

只有当前任务本身是 Runner governance / authority change 时，才继续读取 `INFRASTRUCTURE_CONTRACT.md`、`SSOT.md`、`ACCEPTANCE_MATRIX.md` 等稳定治理文件。

`README.md` 只做人读简介，不是 Current Authority。

## 2. Activation Boundary

本仓不是普通 VF 开发任务的默认入口。

只有当前任务已经证明需要独立 Machine Proof、Public-safe Harness/Evidence，或 native CI 已分类为 `BLOCKED_INFRA` 且需要已注册 fallback 时，才进入本仓。

固定：

```text
P0X != Runner activation
L2/L3 != Runner activation
Git change != Runner activation
Runner = on demand proof capability
```

## 3. Runner Authority

固定测试空间只有：

```text
PUBLIC  = llhzx2018/system-runner-public
PRIVATE = llhzx2018/core-free-runner-private
```

`core-test-runner` = `DELETED / TOMBSTONE / MIGRATION PROVENANCE ONLY`。

禁止为同类问题创建第三套长期 Runner / Test Storage；先复用已注册能力。

## 4. Public / Private Boundary

Public 允许：Synthetic Fixture、公开测试输入、公共 Harness、脱敏 Evidence、非敏感日志与测试元数据。

Public 禁止持久化：私人源码、PRIVATE_DATA、真实数据库、Production Backup、Secret Value、Session/Cookie、管理员凭据或其它私密资产。

经授权验证私有 Exact Source 时，只能通过 Runtime Secret 在 Hosted Runner 临时工作区 checkout；私有源码不得进入 Public Git History 或 Public Artifact。

## 5. Workflow Lifecycle

`main` 只承载 Current Runner 基线与已裁决为可复用的公共 Harness。禁止 Force Push / History Rewrite。

重复版本 Lane 若只是沿用同一验证形状并替换 Version / SHA / Tree / from_versions，不得继续靠全文搜索替换旧 Workflow。优先使用 `scripts/ephemeral_lane_spec.py` 把 Lane identity 收敛到单一 spec，再由模板/Workflow 消费；在触发 Runner 前必须执行 `audit-rendered` 对最终 Workflow 做 target-owned identity preflight，旧版本仍可作为 source version，但不得残留在 TARGET_VERSION / TARGET_SHA / --target-version 等目标身份位置。产品专用验证逻辑仍可保持在临时 Lane，不因此升级为永久通用 Workflow。

一次性项目验证默认：

```text
temporary branch / PR
→ exact-source machine proof
→ public-safe evidence
→ CLOSE WITHOUT MERGE
```

一次性 Lane 的 Done Condition 不是“Runner 已出结果”，而是：

```text
evidence readback complete
+ result classified
+ no further rerun needed
+ temporary PR closed in the same task chain
```

除非当前任务明确仍在等待下一次 rerun / OWNER decision / downstream Gate，否则不得把临时 PR 长期留在 OPEN 作为“历史记录”；历史由 closed PR / Run / Git 保存。关闭临时 PR 不等于删除 branch 或重写历史，branch 删除仍是独立 destructive cleanup。

只有正式裁决为可复用公共能力的内容才允许进入 main；一次性验证不得长期扩张 Active Workflow Surface。

## 6. Machine Truth

AI 不能自签 Machine PASS：

```text
PASS          = 机器真实执行并通过
FAIL          = 机器真实执行后失败
BLOCKED_*     = 基础设施 / Evidence 阻塞
NOT_PROVEN    = 尚无独立 Machine Proof
```

Harness / Assertion / Runner 故障必须与被测 Source FAIL 分开分类。

私有仓 native GitHub-hosted CI 出现以下组合时，可直接归类为 `BLOCKED_INFRA_PRIVATE_HOSTED`：

```text
repository = private
job conclusion = failure
runner_name = null / missing
steps = []
+ registered Public Runner allocation is healthy in the same operating window
```

命中该指纹后：

- 不得把它写成 Product / Source FAIL；
- 不得仅为了“让私有 CI 变绿”修改产品 Workflow；
- 同一基础设施状态下不得机械重复 rerun 空 Job；
- 当前任务若仍需要独立 Machine Proof，直接路由已注册 Public Runner 做 transient exact-private-source checkout；
- `quota / budget / payment / account policy` 等具体根因，在没有账户级证据前保持 `NOT_PROVEN`，不得从零 step 现象反推成已证明 Billing 结论。

## 7. Safety / User Boundary

Secret / Token 只通过 GitHub Actions Secrets / Runtime Injection 使用，不写入普通文件、Fixture、Artifact、日志或 Evidence。

未经明确授权，不执行 Release、Tag、Production、Destructive 操作，不修改无关产品仓。

用户负责目标、重大治理裁决和高风险授权；用户不是 Runner / CI / Git / Shell Operator。能通过当前已注册能力完成的执行、诊断与重试应由 Agent 自动完成。

## 个人小团队交付简化 · 跨仓统一指针（OWNER 2026-11-09）

本仓自有开发遵循 [GOV-DOC 唯一规则源](https://github.com/llhzx2018/gov-doc/blob/main/governance/agent/VF_DEVELOPMENT_SYSTEM_V2.md#个人小团队先开发先交可试用候选正式发布另验)：`DEV_READY`（源码完成）、`OWNER_TRIAL_CANDIDATE`（明确非正式的 Owner 手工试用包）、`FORMAL_RELEASE_READY`（满足适用正式发布门禁）分开。测试环境缺失不阻断可独立完成的源码开发及诚实标注的候选交付，不无限循环 Runner/CI；不得虚报机器 PASS、取消必要备份/回滚或自动写入 Production。项目固有安全、权限、生命周期和高风险边界仍有效。
