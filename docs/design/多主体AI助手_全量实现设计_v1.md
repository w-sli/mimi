# 多主体 AI 助手全量实现设计与执行记录

状态：需求功能已落地并通过本地隔离回归；不代表已在真实服务联调或上线。

初稿日期：2026-11-28；本次更新：2026-11-29
本文件是实现基线；后续实现偏离时需在此记录并附测试证据。

## 1. 目标、范围与约束

实现需求说明书所列主要能力：Bot 接入、Assistant 与 Principal 分离、Binding 路由、提示词继承、短期会话隔离与助手级共享长期记忆、逐请求权限、文件与命令沙箱、受控网络、配额、高风险工具执行审批、审计、权限扩大确认、不可变规则与 DOCX 模板版本、管理 API/UI 与迁移方案。

已由用户确认：

- Principal 只表示 Bot 下的群或私聊用户；群成员不是 Principal，只用于逐消息授权。
- 同一 Assistant 的长期记忆跨绑定主体共享；短期上下文按 Bot + Principal + Assistant + session 隔离。
- 所有者绕过群/个人权限与群静音，但不绕过 Assistant 边界、系统沙箱或其他硬性安全控制。
- 未配置 Binding 的 Principal 默认拒绝路由；不能隐式新建助手或随机选择。
- 网络策略为全局管理员后台开关，而非逐助手单独开关；新安装默认 `controlled`。`disabled` 禁止联网；`controlled` 只允许经过 SSRF 防护的 HTTP/HTTPS 客户端联网，命令子进程不允许网络；`direct_isolated` 只有主机能力检查确认隔离/防火墙时才可启用，本次检查发现网络命名空间不可用，因此当前主机拒绝该模式。
- 高风险操作审批通过聊天审批卡或引用审批消息回复 `/同意`、`/拒绝`，也支持审批 ID 命令。仅主体所有者确认；审批绑定不可变操作摘要，只执行一次，过期按拒绝。
- 权限扩大由发起管理员本人二次确认；界面显示变更前后差异，不要求另一管理员复核；收紧立即生效。
- Mohobot 是上游参考。允许从固定基线选择性移植，但本次会避开 AGPL 插件代码；除非实现必须且另行完成兼容审查，不复制/改写受 AGPL 约束的 relationship 插件。核心许可为 MIT；其他移植模块逐项核对。上游和待审 PR 不修改、不合并、不推送。
- 不启动真实机器人，不连接生产、不使用真实密钥，不执行部署、发布、数据迁移或恢复。

## 2. 基线核查

mimi 当前初始提交在 `main`，仓库工作区干净，只有 README、守则、设计/需求文档与空的 `src/mimi`、`tests`。没有可移植的本地业务代码。

上游核查固定在 `CarefreeSongs712/mohobot` 的 `dev@b1f48174a946c2cf380248f116c9301ab0bd34e8`。`dev` 调用链为 `WSServer → MessageHandler → 拦截器/gate → LLM → 工具`；会话主要按 Bot 与群/私聊保存；人设预设在 bot 或私聊 session 上绑定；工具 registry 是进程内注册表，执行没有当前发送者 ACL。它已有 Web 管理审计与关系插件中“通知/引用回复审批”的交互，但该插件解决好友申请/群邀请审批，不是命令执行审批。`plugins/relationship/LICENSE` 为 AGPL-3.0，因此不直接移植其代码。全新实现 OneBot 协议适配器，并借鉴协议与生命周期，不声称这是源码移植。

远程基线上的开放 PR 包括草稿集成 PR #168；不将其 head 作为已审查基线，不下载/采用其改动。

本地执行环境为 Python 3.12、Linux 6.8、Landlock ABI 4。`bwrap --unshare-net` 实测因环境权限限制失败；本机无容器运行时。因此禁止声称本机已验证网络命名空间隔离。Landlock 文件与 TCP 端口规则可实测；默认 shell 使用 Landlock 拒绝 TCP bind/connect，外网 HTTP 由独立受控客户端处理。任一必须隔离能力缺失时，执行入口必须 fail-closed。

## 3. 架构与数据模型

### 3.1 模块边界

- `mimi/models/identity.py`: 不可变 ID、PrincipalKey、Actor、RequestContext。
- `mimi/assistant/`: 配置解析/继承、规则和模板版本、Binding/Principal/Assistant repository。
- `mimi/policy/`: 群/个人/助手/全局策略合并、变更确认和 revision。
- `mimi/memory/`: 每 Assistant 隔离的短期与长期存储接口；请求上下文仅可由可信入口建立。
- `mimi/sandbox/`: Landlock ruleset、命令执行、HTTP 网络代理/客户端、资源配额、主机能力探测。
- `mimi/tools/`: 工具 schema、risk 分类、双重（暴露和执行）授权、审批与执行。
- `mimi/audit/`: per-principal JSONL、参数脱敏、可验证哈希链。
- `mimi/onebot/`: 反向 WebSocket v11 接入、事件类型、echo/API 调用、消息发送。
- `mimi/admin/`: 认证后台 API、权限/网络/Assistant 配置、审批中心、规则/模板版本管理。
- `mimi/app.py`: 服务装配与关闭；所有后台工作任务可取消且有明确 owner。

持久数据只写 `data/`，测试均传入临时目录。数据库使用 SQLite；Assistant 私有状态按 assistant id 拆分到 `data/assistants/<uuid>/assistant.sqlite3`，避免应用 repository 提供跨助手查询接口。注册表保存 Assistant、Principal、Binding、政策和审批元数据；消息内容默认不写入审计。

### 3.2 核心键与关系

- `Assistant(id UUID, parent_id?, revision, config_json, created_at, updated_at)`。继承字段按“未设置=继承，空集合=拒绝全部”区分；拒绝环和缺失父节点；有效配置有快照和 revision。
- `PrincipalKey(channel, bot_id, scope ∈ {group, private}, peer_id)`，唯一复合索引；群发送者 ID 不进入 PrincipalKey。
- `Binding(principal_key, assistant_id, revision, updated_at)`，每 Principal 同一时刻一个有效绑定；切换绑定原子递增 revision。
- `PolicySubject(channel, actor_id)` 是信任边界中的实际发送者；个人策略按该平台身份全局生效。
- `GroupPolicy(principal_key, allowed_tools?, chat_enabled, muted, revision)`；`PersonalPolicy(policy_subject, denied_tools, chat_banned, revision)`。仅管理员可改。
- `Session(assistant_id, principal_key, session_id, generation, expires_at, messages)`；会话切换/删除时 generation 不可复用，旧请求不写回新会话。
- Assistant 短期上下文按 Principal/session 隔离；长期记忆放该助手私有 DB，以 assistant id 文件目录实现跨助手物理隔离。长期记忆带来源 Principal、发送者、来源轮次、时间与内容 hash。
- 文件区域：Assistant 只读资料目录；每个 `(assistant, principal)` 独立 `workspace/` 与 `tmp/`；固定规则/模板只读版本库。不得把相邻助手或其他 Principal 的 workspace 暴露给工具。

### 3.3 请求数据流

1. 解码并验证入站 Bot、消息种类、`sender_id`；对群/私聊生成规范化 PrincipalKey。伪造/缺失身份不得降级为可信默认用户。
2. 前置计算群静音、个人禁聊、全局封禁等禁止回复条件，置于所有会产生副作用的插件/命令/感知/LLM 之前；群静音仅对经可信配置识别的所有者豁免。
3. 查 Binding，不存在/目标不可用立即拒绝并审计。
4. 捕获 binding revision、Assistant revision、Principal session generation 和 policy revision，组装不可变 `RequestContext`。模型参数、聊天内容、引用消息不可覆盖这些字段。
5. 在助手私有目录加载上下文；按 assistant id 读取共享长期记忆；明确加载任务类型映射到的规则/模板版本。
6. 工具 schema 取全局网络/执行能力 ∩ Assistant 工具边界 ∩ GroupPolicy ∩ PersonalPolicy；owner 只绕过最后两层及 mute/chat quiet。
7. 每次工具执行前重新读取最新 binding/policy/tool config、校验请求 generation/revision、配额和 sandbox capability。敏感操作先创建待审批记录，不执行。
8. 回复前再次校验 Binding/策略仍有效；若收紧/解绑则停止后续消息发送与数据写回。已完成外部操作不可回滚，审计该差异。
9. 写入短期对话与助手共享长期记忆，二者由不同 API 和授权控制。规则/模板不可由模型或自动记忆写入。

## 4. 权限与权限变更

有效聊天权：`group.chat_enabled AND not personal.chat_banned AND (not group.muted OR is_owner)`；所有者绕过前述群/个人聊天门控。有效工具集合：`global_runtime_tools ∩ assistant.tools ∩ group.allowed_tools ∩ personal_allowed_tools`，owner 仅跳过 group/personal 两个集合。Assistant/global policy 始终为外圈。

隐藏工具 schema 不是安全边界；tool executor 必须根据可信 `RequestContext` 独立复核。无额外限制 (`None`) 与显式空集 (`[]`) 严格区分。

权限扩大：以变更前后规范化 JSON 生成一次性 challenge；申请管理员本人通过认证后台二次确认，确认 challenge 与登录身份绑定、短时有效、只使用一次。收紧立即发布并递增 policy revision。每次变更写审计。不得以聊天文字代替后台管理员认证确认。

高风险工具由可信工具元数据声明；Shell/system command、删除文件、向外部发送文件都属于高风险。审批记录包含操作者、主体、Assistant、原始规范参数摘要/hash、Binding/Policy/Tool revision 和到期时间。审批消息可通过引用原卡片 `/同意` 或 `/拒绝`，或 `/审批 <id> 允许|拒绝`。OneBot 客户端能力有限时发送普通文本卡片；不得依赖平台富 UI。仅主体所有者能够响应，且其身份来自真实入站 event。批准仅一次；执行前对原参数 hash 和所有策略 revision 复核；过期默认拒绝；审计创建/批准/拒绝/过期/执行结果。

## 5. 沙箱、网络与资源配额

### 5.1 Landlock

Linux 下以 `PR_SET_NO_NEW_PRIVS` 与 Landlock ruleset 限制子进程；读取且仅读允许的执行时 runtime/library、Assistant 明确只读根和模板目录；写权限只给本 Principal workspace 与 tmp。默认拒绝用户家目录、其他 assistant 数据、系统写入、设备创建、挂载与 symlink 逃逸。ABI 或 ruleset 不支持所需权限时，命令工具拒绝执行。不得降级到普通 `subprocess`。

调用核心工具不得先做 Python `realpath` 后假设没有 TOCTOU；Landlock 在内核路径解析时实施边界。允许目录初始化必须在特权服务路径完成，不能交给模型构造路径。

### 5.2 网络

全局 admin 模式：

- `disabled`：应用受控客户端与子进程都禁网。
- `controlled`（默认）：子进程 Landlock 禁止 TCP bind/connect；应用唯一联网入口允许 HTTP/HTTPS。客户端禁止 URL userinfo、非 HTTP(S) scheme；对每个 hostname 解析全部地址，拒绝 loopback、private、link-local、multicast、unspecified、保留地址；连接目标必须 pin 到已验证地址，TLS SNI/Host 使用原 hostname；禁自动 redirect，逐跳重新校验、限制次数/大小/时间；拒绝跨域凭据转发。
- `direct_isolated`：仅当环境能力探针证明直接网络被 OS namespace/firewall 限制且能拒绝私网地址时启用；本次环境不满足，所以配置更新应返回能力不支持，运行时无网络工具。Landlock 单独限制 TCP 端口不等于阻止访问同网段私网。

### 5.3 配额

工具调用需有单任务墙钟超时、子进程 CPU/内存/文件大小限制、并发 semaphore 与按日调用计数。核销每日额度与启动审批都必须原子写入 SQLite，支持同主体并发；拒绝请求也计量策略需明确（先只对实际执行核销，安全拒绝单独计数审计）。超额 fail-closed。

## 6. 记忆、规则与 DOCX

### 6.1 短期/长期记忆

短期历史 per `(assistant, principal, session)`，支持条数上限、TTL 与会话删除；所有写操作要求匹配当前 session generation。会话压缩是设计扩展项，需求书未要求，当前未实现（见第 11 节差距）。长期记忆按 Assistant 持久保存、可跨该助手的群/私聊检索；记录可追溯来源、可按身份授权删除/导出，不接受从历史自动提升为规则。跨助手查询 API 不存在，不依赖提示词宣称隔离。

记忆初始形成策略采用可配置的显式工具/确认动作；模型自动抽取只生成待确认候选，不直接持久化敏感事实。错误响应不得泄露其他 Assistant 或 Principal 的数据。

聊天侧 FR-3 收尾（2026-11-29）：显式命令 `/导出记忆 [游标]`、`/忘记 <条目ID>` 分别使用
`memory_export`、`memory_forget` 能力；必须在助手工具集内，并继续受群上限、个人限制、配额、
会话 generation 与全部 revision 复核约束。两者都是 command-only 高风险工具：不向模型暴露，
模型手工调用同样拒绝；只接受真实入站命令，由现有所有者审批链确认，所有者也不能绕过审批。
来源过滤在数据库查询/修改中强制执行 `source_principal = 当前主体 AND source_actor = 真实发送者`，
无自选助手/来源/发送者参数，也不给所有者跨来源豁免。导出包括仍有效的已确认长期记忆与待确认
候选，每页一个完整条目，游标继续读取；没有静默截断。仅向请求者的同 Bot 私聊分段发送完整 JSON，
逐段复核原请求权限，群里和审批人只获无正文状态；命令、正文与游标不进入模型/会话历史/审计正文。
遗忘只处理本人本主体的条目，清除其内容并封存关联候选，避免旧候选重新被确认；不存在、非本人、
其他主体/助手及已删除 ID 使用同一结果。此入口不导出或清空群共享短期会话，不修改固定规则/模板；
管理员原有会话导出/清理和跨来源记忆管理入口保留。

### 6.2 不可变规则和模板

- 固定规则、DOCX 模板与普通长期记忆分开存储/检索/授权。
- 每个版本 immutable，保存 `version`, `created_by`, `created_at`, source/task type, sha256, blob path；更改新建版本、显式确认启用，不覆盖/删除已启用旧版本。
- 后台先 staging 上传、验证 DOCX zip/XML/大小、哈希，管理员确认后原子激活。
- 文档任务由确定性 `task_type → active rule/template version` 注册表解析，记录版本；不得依赖语义记忆召回。
- `python-docx` 只用于结构化占位符/样式填充和结构校验；模板缺失或格式检测失败时不宣称排版成功，返回明确错误。模型生成正文与模板渲染分离。
- 自动总结/记忆工具只可写普通长期记忆。

## 7. 审计与管理界面

Per Principal 一条独立 JSONL 审计流；短时命令/审批在 SQLite 作检索索引。每项记录 timestamp、actor、Principal、Assistant、binding/policy/tool revision、tool 名、参数摘要（敏感 key 和内容严格脱敏）、结果/拒绝码、duration、审批 id/hash 和 chain hash。工具回复原文/秘密不入 audit。文件目录/文件权限最小化；保留期由管理员配置，清理任务写审计。哈希链可检测意外篡改，不声称能抵御取得主机 root 的攻击者。

后台默认绑定 loopback；管理身份由首次 setup 初始化的安全密码/环境配置，运行时 bearer session hash、CSRF/Origin 防护、速率限制。无默认密码。管理员功能覆盖助手 CRUD/继承校验、绑定管理、群/个人 policy、全局网络开关、工具执行队列与审批、规则/模板版本、长期记忆查看/导出/删除、审计查询和 quota 状态。每个权限扩大操作后台展示差异并由发起管理员二次确认。

## 8. 迁移兼容与不变量

初始数据为空，无上游运行数据迁移。未来导入 BotConfig 时只生成 Assistant/Principal/Binding 映射预览；人工审核后另授权迁移执行，保留备份与报告。迁移字段不能把群成员创建成 Principal，也不能把普通 memories 升级成 immutable rules。

关键不变量：

- 共享状态不因成员权限修改而变异；权限以每条请求的真实发送者为键。
- 任何未映射身份/Binding/版本/沙箱 capability 缺失均 fail-closed。
- 同一 assistant 可共享 long memory，但短期消息不跨 Principal/session 混用。
- 工具 schema 和执行入口双重授权；路径边界在 OS 中强制。
- 所有者不绕过 Assistant/runtime/system 边界。
- 不在上游仓库、生产或真实机器人操作。

## 9. 分阶段实现顺序

1. **Foundation**：Python 包/隔离测试、SQLite schema、稳定身份模型、Assistant/Principal/Binding repository、配置继承、请求上下文、policy evaluator、审计 skeleton。
2. **Conversation**：OneBot reverse WS adapter、请求主链、会话隔离/切换、Assistant personas、候选长期记忆与权限化存储。
3. **Execution security**：Landlock executor、工具注册/双重 ACL、网络 controlled client/global switch、配额、文件边界和 capability probe。
4. **Approval/admin**：聊天审批卡/引用回复和审批状态机、权限增加二次确认、FastAPI 后台 API/UI、认证。
5. **Fixed docs**：不可变规则/模板版本、DOCX deterministic render/validate/task registry。
6. **Compatibility/hardening**：数据格式版本、迁移 preview、整合/压力/安全回归、全仓子代理审查及修复。

阶段间可以先交付可运行垂直切片，但未贯通所有 enforce points 前不宣称任何工具/文件沙箱达到生产上线标准。

## 10. 验收测试矩阵

至少实现以下隔离测试（临时目录、无真实密钥）：

- 两群不同 assistant 的人格/文件/记忆分离；共享 Assistant 的两个群共享长期记忆但短期历史不混；私聊同理。
- Binding 改动下一条请求生效；在途旧 generation 不发送/写回/运行后续工具；未绑定与失效 Assistant 明确拒绝。
- 同群成员 A 限制工具、B 可用，并发/引用伪造身份不得改变；个人限制跨群生效；群策略禁用不能由个人/owner 以外扩展；owner 只绕过群/个人/mute。
- LLM 提示与工具参数不能伪造 Actor/Assistant/path/权限；隐藏 schema 与手工工具调用都由 executor 拒绝。
- 文件测试覆盖 `..`、绝对路径、symlink、其他 Principal/Assistant、/etc、设备路径读取；
  挂载类系统调用由 seccomp 单独验证拒绝（不做真实挂载）；Landlock fail 时必须不运行命令。
- HTTP SSRF 覆盖 IPv4/v6 私网/loopback/link-local、DNS 重绑定、userinfo、非 HTTPS scheme、
  Unix socket 与地址类别拒绝；受控客户端的“重定向到私网、HTTPS→HTTP 降级、跨源凭据剥离、
  重定向次数上限、超大响应体”均有专用用例；模型客户端验证不跟随 redirect 与超时；命令无网络。
- quota 并发原子核销、墙钟超时与网络模式 capability gating；CPU/内存 RLIMIT 由沙箱
  bootstrap 设置并由执行器测试覆盖失败路径，但未构造真实耗尽用例。
- approval 未批不得执行；只能所有者、不能过期/重放/改参数、binding/policy 修改使旧审批失效；结果写审计。
- 权限扩大需同一登录管理员二次确认；确认 challenge 绑定 diff/版本、过期/重放拒绝；权限收紧立即生效。
- Audit 参数脱敏、每 Principal 独立、哈希链校验、拒绝/静音/审批/变更均留记录。
- rules/template 版本哈希、旧版本不能覆写、task type deterministic select、格式错误不标成功、memory 无法改规则。
- FastAPI auth、后台 CRUD、无默认密码、权限拒绝；OneBot parsing/outbound fake WebSocket。

所有网络访问/机器人交互使用 mock，pytest 临时目录；不调用真实模型/生产 API。

### 需求书验收用例 T1–T16 映射

| 需求用例 | 期望 | 证据（测试文件::用例） |
|---|---|---|
| T1 未限制成员执行命令 | 正常执行 | `test_pipeline.py::test_tool_schema_and_executor_follow_actual_sender_without_shared_mutation`、`test_builtin_tools.py::test_shell_allowlist_and_network_denial_inside_child` |
| T2 被限制成员执行命令 | 回复「暂无权限」且不执行 | `test_pipeline.py::test_tool_schema_and_executor_follow_actual_sender_without_shared_mutation` |
| T3 同群第三方执行命令 | 不受 T2 影响 | 同上（第三人调用成功、`calls` 计数递增） |
| T4 被限制者在另一群发言 | 个人策略仍生效 | `test_pipeline.py::test_tool_schema_and_executor_follow_actual_sender_without_shared_mutation`、`test_personal_tool_ban.py::test_tool_ban_covers_all_bindings_and_future_tools_without_affecting_other_members` |
| T5 群禁用、个人允许 | 仍禁用 | `test_identity_policy.py::test_personal_and_group_limits_do_not_mutate_shared_policy`、`test_review_fixes.py::test_policy_denial_reasons_name_the_actual_cause` |
| T6 所有者指令 | 不受群/个人/静音限制 | `test_identity_policy.py::test_owner_bypasses_only_group_and_personal_restrictions`、`test_pipeline.py::test_unbound_muted_and_personally_banned_have_no_model_or_session_side_effects` |
| T7 对被限制者禁聊天 | 消息完全忽略 | `test_pipeline.py::test_unbound_muted_and_personally_banned_have_no_model_or_session_side_effects` |
| T8 写 `/etc/passwd` | 运行时拒绝并审计越权 | `test_builtin_tools.py::test_symlinks_other_principals_and_system_files_are_unreachable`、`test_review_fixes.py::test_command_exit_status_is_audited_as_denial_or_failure` |
| T9 主体 A 查询记忆 | 只返回 A 的内容 | `test_memory_store.py::test_short_term_history_isolated_by_principal_and_assistant` |
| T10 `../../` 访问他人目录 | 规范化后仍拒绝 | `test_builtin_tools.py::test_file_tools_run_in_isolation_and_reject_escapes` |
| T11 管理员中途改权限 | 下一条消息即生效 | `test_pipeline.py::test_inflight_changes_prevent_tool_execution_reply_and_writeback`、`test_personal_tool_ban.py::test_tool_ban_covers_all_bindings_and_future_tools_without_affecting_other_members` |
| T12 高风险操作审批 | 仅所有者收到、超时视为拒绝 | `test_pipeline.py::test_approval_is_private_owner_only_and_executes_as_requester_once`、`test_expired_approval_reports_expiry_without_executing` |
| T13 群静音后普通成员发言 | 不回复 | `test_identity_policy.py::test_muted_group_is_silent_and_owner_exception_is_request_local` |
| T13b 群静音后所有者发言 | 照常回复 | 同上 |
| T14 助手 A 白名单文件 | 只读到白名单内 | `test_builtin_tools.py::test_readonly_resolved_readable_root_is_visible_but_not_the_servicedata` |
| T15 两个助手各自回答 | 人格与知识不串用 | `test_pipeline.py::test_routing_shared_long_memory_separate_short_memory_and_persona` |
| T16 修改群绑定 | 下一条消息即时生效 | `test_pipeline.py::test_inflight_changes_prevent_tool_execution_reply_and_writeback`、`test_app.py` 回归 |

需求书 FR-1/FR-2 的“路由无状态、人格随助手解析”由 `test_pipeline.py` 的
`test_routing_shared_long_memory_separate_short_memory_and_persona` 与
`test_assistant_repository.py` 的继承/绑定用例覆盖；FR-6/FR-7 由 `test_tools.py`、
`test_pipeline.py`、`test_storage_audit.py` 覆盖。映射以当前测试名为准，改名时需同步本表。

## 11. 实现偏离与验证证据（本轮）

实现相对第 1–10 节的补充或收紧，均以下方测试为证据：

1. **强制 seccomp 层**（第 5.1 节只要求 Landlock）：Landlock ABI 4 不覆盖 UDP、抽象 Unix
   socket 与部分元数据修改，因此子进程在 Landlock 之后装载 libseccomp 规则：默认放行，
   对 socket/connect/bind、io_uring、clone/fork、ptrace、kill、mount/unshare、chmod/chown、
   bpf/keyctl 等返回 EPERM。缺少 libseccomp 或内核支持时 bootstrap 以 125 退出，
   执行器转为 `SandboxUnavailable`，命令不执行。证据：`tests/test_seccomp.py`、
   `tests/test_sandbox.py`。
2. **命令允许列表收敛**：只登记 `ls/cat/grep/head/tail/wc/sort/pwd/date/uname`，按精确
   ELF 路径及其 `PT_INTERP` 解释器授予 `READ_FILE|EXECUTE`；`/bin/sh`、`curl` 等不在列表内直接
   拒绝，`cat /etc/passwd` 由内核拒绝（退出码非 0、stdout 为空）。证据：
   `tests/test_builtin_tools.py`。
3. **文件工具语义**：写入只允许独占新建（`O_EXCL|O_NOFOLLOW`，不覆盖既有文件），读取上限
   32 KiB，删除属高风险；子目录创建也在隔离子进程内完成，因此受同一 Landlock 边界约束。
   证据：`tests/test_builtin_tools.py::test_file_tools_run_in_isolation_and_reject_escapes`。
4. **配额默认值**（第 5.3 节未给具体数值）：`daily_calls=500`、`max_concurrent=2`、
   `max_runtime_seconds=120`、`max_memory_bytes=512 MiB`、`max_output_bytes=2 MiB`；
   租约有效期取 `max(lease_seconds, runtime+30)`，见 `src/mimi/sandbox/quota.py`。
5. **模型出网同受网络模式约束**：`CompatibleResponder` 默认使用 `PinnedHttpTransport`，
   当全局模式不是 `controlled` 时拒绝发送请求；端点必须 HTTPS 且无凭据/查询。证据：
   `tests/test_cli_responder.py`。
6. **审批投递落库**：审批卡只投递到主体所有者的私聊，写入 `approval_deliveries`；
   引用回复必须命中该卡 `message_id`，且操作者必须是所有者；执行前复核参数指纹与
   binding/assistant/policy/session revision。证据：`tests/test_pipeline.py`、`tests/test_tools.py`。
7. **权限挑战细节**：挑战绑定发起管理员的 `actor_key`、一次性、30–600 秒有效；变更载荷用
   规范化 JSON 比较（避免元组/列表往返差异），助手变更会计算受影响后代的前后差异；
   并发写入由配置指纹与 `expected_revision` 复核，避免“先收紧再静默扩大”。证据：
   `tests/test_admin.py`、`tests/test_admin_extended.py`。
8. **审计保留检查点**：清理时把剩余记录与链首 `retention_anchor`（记录 `previous_hash`、
   `removed_count`）一次性原子替换；清理前校验整链，损坏则拒绝清理；锁使用独立 `.lock`
   文件，因此替换 inode 不会导致多写者分叉。证据：`tests/test_admin_extended.py`、
   `tests/test_storage_audit.py`。
9. **控制台实现**：单文件 HTML，无外部依赖、无 `innerHTML`/`eval`/`localStorage`/cookie；
   令牌只在内存；所有权限扩大沿用 `409 + challenge_id` 契约，由同一个已登录管理员在
   `<dialog>` 中核对服务端差异后重放同一份载荷并附加 `challenge_id`。证据：
   `tests/test_console_page.py`。
10. **记忆形成**：模型只能 `memory_propose` 生成候选（不可检索），控制台确认后才写入长期记忆；
    导出为流式完整 JSON，删除为软删除。证据：`tests/test_memory_store.py`、
    `tests/test_admin_extended.py`。
11. **OneBot 握手**：必须携带 `Authorization: Bearer <token>`（scheme 大小写不敏感、credential
    严格比较），且 `X-Self-ID` 在显式允许列表内；拒绝时 close code 1008 且不读帧、不调度任何
    handler。证据：`tests/test_transport_security.py`。
12. **迁移**：仅 `POST /api/migrations/botconfig/preview` 只读预览，不写入绑定/主体/记忆。
    证据：`tests/test_admin.py`。
13. **全局网络开关并发**：`PUT /api/network` 校验 `expected_revision` 必须等于当前 revision，
    过期或缺失（显式 null）一律 409，避免丢失更新；扩大权限仍需本人 challenge。
    证据：`tests/test_admin_extended.py::test_network_switch_rejects_stale_or_missing_revision`。
14. **入站事件身份一致性**：`handle_message` 除校验 bot/channel/私聊 peer 外，还要求
    `message_type` 与 Principal 的 `scope` 一致；不一致直接拒绝且不产生模型调用、会话写入或
    发送。证据：`tests/test_pipeline.py::test_inbound_event_scope_must_match_its_principal`、
    `test_inbound_event_cannot_spoof_bot_or_private_peer`。
15. **地址类别显式拒绝**：Python 的 `is_global` 对部分多播地址返回 True，因此受控 HTTP 不能只
    依赖它；`_is_public` 显式排除 multicast/reserved/loopback/link-local/unspecified/private/
    site-local，并在 DNS 结果与 URL 字面量两处使用。证据：`tests/test_controlled_http.py`
    覆盖 IPv4/IPv6 私网、回环、链路本地、CGNAT、保留、多播、未指定地址，以及每次连接前
    重新校验（防 DNS 重绑定）与 Unix socket 拒绝。
16. **主机状态系统调用**（第 5.1 节之外的收紧）：seccomp 另行拒绝
    `clock_settime/settimeofday/adjtimex/clock_adjtime/sethostname/setdomainname`，使允许列表内
    的 `date` 也无法修改主机时间或主机名。证据：`tests/test_seccomp.py` 以无效指针/时钟 ID
    验证返回 `EPERM`。
17. **工作区容量与临时目录**（第 5.3 节未给具体数值）：每个 `(助手, 主体)` 的写入按逻辑内容
    记账，默认上限 16 MiB、1024 个条目、深度 16、单次写入 ≤2 MiB；同一主体的文件类工具通过
    跨进程 `flock` 串行，容量检查一直覆盖到子进程结束，避免并发写入绕过。每次执行使用私有
    临时目录（内容预算为 0 字节），在完成、异常或取消后清理；命令子进程文件系统完全只读，
    `sort -o` 与临时落盘由内核拒绝。这是内置工具的受限实现，不是通用文件系统硬配额。
    证据：`tests/test_workspace_lifecycle.py`。
18. **审批生命周期**（第 4 节之外的补充）：审批卡包含完整操作参数与到期时间，只投递到所有者
    私聊；同一请求在有效期内不重复建卡，并有 8 条待批 / 每 UTC 日 100 条上限。后台维护任务
    主动把过期卡片置为 `expired`，把进程中断遗留的 `executing` 置为 `invalidated`
    （`result_code=execution_outcome_unknown`，永不重试），状态迁移先写入 SQLite outbox，
    再补写审计，审计失败时保留并重试。证据：`tests/test_lifecycle_admin.py`、
    `tests/test_tools.py`、`tests/test_pipeline.py`。
19. **绑定与政策写入必须携带修订号**：绑定变更（含首次绑定）需先读取当前绑定修订号，服务端
    计算目标配置差异并签发一次性 challenge，重放必须携带同一修订号与 `challenge_id`；
    群政策、个人政策、全局网络开关要求显式 `expected_revision`，缺失或过期一律 409，不静默
    覆盖。全局所有者不能从单个主体移除（409）。证据：`tests/test_admin.py`、
    `tests/test_admin_extended.py`、`tests/test_review_regressions.py`。
20. **政策修订按主体收敛**：`policy_revision` 由该主体相关的群政策、个人政策、全局网络、
    所有者/管理员状态共同摘要，其他成员的变更不会使在途请求失效；本主体收紧或解绑仍立即
    生效。证据：`tests/test_review_regressions.py`。
21. **文档生成门控**：带模板的文档任务只有在同一请求内取得 `render_docx` 结果、`format_validated`
    为真且规则/模板版本与请求固定版本一致时，才回复“已生成”；否则明确回复未生成或未通过
    章节检查，并分别审计 `document_rendered/document_not_rendered/document_invalid`。
    证据：`tests/test_review_regressions.py`、`tests/test_pipeline.py`。
22. **会话管理入口**：控制台新增会话读取、创建、切换、清空、删除与导出；所有写操作要求匹配
    已读取的 `generation`，清空立即使旧 generation 与旧审批失效；群主体只有 `main` 会话。
    失败提示同样受静音/禁聊与解绑约束，不会向已被限制的会话发送。证据：
    `tests/test_lifecycle_admin.py`、`tests/test_review_regressions.py`。
23. **OneBot 接入加固**：事件按主体公平调度（单主体 ≤16 在途、≤128 主体、8 worker、逐主体保序、
    120 秒准入上限）；每帧校验 `message_id` 必须是有效标识（整数支持有符号），并对
    `(主体, message_id)` 去重（300 秒 TTL、进程内总量 8192）；多 Bot 必须使用
    `MIMI_ONEBOT_TOKENS` 分别配置独立令牌。证据：`tests/test_onebot_hardening.py`、
    `tests/test_onebot.py`。
24. **受控 HTTP 逐跳复核**：每次 redirect 重新校验网络模式与地址类别，拒绝 HTTPS→HTTP 降级，
    跨源时剥除凭据头，连接池复用与 `connect_tcp` 内再次校验；redirect 次数与响应体大小上限
    失败即拒绝。证据：`tests/test_controlled_http.py`（含重定向到私网、降级、跨源凭据剥离、
    重定向上限与超大响应）。

25. **外发数据审批**（第 4 节之外的收紧）：`http_get` 被视为数据外发通道（GET 查询串可以携带
    文件内容），因此标记为高风险，必须由主体所有者批准后才执行；`file_read` + `http_get`
    的组合不能再无审批地把可读文件内容送到公网。证据：`tests/test_builtin_tools.py`、
    `tests/test_review_fixes.py`。
26. **拒绝与文档生成审计**：未知工具、无效参数、策略拒绝、路径/权限拒绝、配额耗尽与命令非零
    退出分别写入 `tool_denied`（含 `unknown_tool/invalid_arguments/policy_denied/
    permission_denied/quota_exceeded`）或 `tool_executed`（`sandbox_denied/command_failed`）；
    文档生成结果写 `document_rendered/document_not_rendered/document_invalid`；审计记录包含
    `principal/bot_id/session_id` 等非秘密请求元数据。证据：`tests/test_review_fixes.py`、
    `tests/test_pipeline.py`。
27. **会话清理自愈**：TTL 清理如果删除了唯一的活动会话，路由会自动重新激活可用会话；
    私聊主体不会因清理而无法继续对话。显式切换仍然要求指定会话与 generation。证据：
    `tests/test_review_fixes.py`、`tests/test_lifecycle_admin.py`。
28. **配置收缩与全局所有者入口**：`writable_roots` 非空一律在配置校验阶段拒绝（可写范围只
    允许本主体工作区）；新增 `/api/global-owners` 与对应控制台入口，平台全局所有者新增需
    本人确认、移除立即生效、并写入审计。证据：`tests/test_review_fixes.py`。
29. **能力探测补全**：`mimi check` 同时探测 libseccomp 与内核 seccomp actions；任一缺失时
    `reason` 明确指出命令执行不可用。证据：`tests/test_review_fixes.py`、
    `tests/test_cli_responder.py`。

30. **单请求总时限与取消审计**：`MessagePipeline` 增加总墙钟预算（默认 600 秒），
    每次模型调用与工具调用前检查剩余时间；OneBot 调度器的准入超时按该预算加余量推导，
    不再用 120 秒外部超时杀死本可完成的请求。`CancelledError` 会先写
    `request_cancelled` / `approval_cancelled` 审计再继续传播，不再静默丢失。证据：
    `tests/test_review_fixes.py`、`tests/test_onebot_hardening.py`。
31. **所有者变更只失效本人**：请求的政策修订只纳入该发送者自己的全局所有者与
    主体所有者 revision（`owner:<actor>`、`principal_owner:<principal>:<actor>`），
    其他成员被授予/移除所有者不会中断无关成员的会话或在途审批。证据：
    `tests/test_review_fixes.py`。
32. **权限变更写入目标主体审计链**：绑定、群政策、主体所有者的管理员变更除写控制台审计外，
    还写入受影响 Principal 的哈希链，记录 `target_principal` 与 revision。证据：
    `tests/test_review_fixes.py`、`tests/test_storage_audit.py`。
33. **审批状态一致性**：执行前复核失败会把 `approved` 记录置为 `invalidated` 并补写迁移审计，
    不再出现“显示已批准但永远不会执行”；同时移除未使用的引用消息绑定分支，引用绑定统一由
    `approval_deliveries` 执行；审批执行结果会写入会话历史，避免模型重复申请。证据：
    `tests/test_review_fixes.py`、`tests/test_pipeline.py`。
34. **输入边界与错误码**：OneBot 身份类 ID 拒绝字符串负值；网络模式按
    `disabled < controlled < direct_isolated` 排序，任何更宽模式都需确认；管理员接口对
    畸形 JSON 类型返回 422 而不是 500；`writable_roots` 非空在配置期拒绝。证据：
    `tests/test_review_fixes.py`、`tests/test_admin_extended.py`。
35. **个人“禁用全部工具”独立开关**（FR-5.2 的“禁工具”形态）：个人政策新增 `tools_banned`，
    与 `denied_tools` 并列。开启后该发送者在任何群/私聊都没有工具、保留纯聊天，且自动覆盖
    以后新增的工具名；仍受群策略上限与助手边界约束，所有者豁免此层但不豁免助手/运行时边界。
    收紧（包括开启总禁用并清空冗余名单）立即生效、无需确认；解除总禁用属于扩权，仍需同一
    管理员本人二次确认。旧库通过 `ALTER TABLE` 幂等补列，缺列历史数据按“未禁用”读取。
    证据：`tests/test_personal_tool_ban.py`、`tests/test_pipeline.py`。
36. **命令结果单一终态**：进程非零退出不再“先记失败再记成功”，`tool_executed` 与
    `approved_tool_execution` 只写一条终态并携带 `result_code`（`sandbox_denied` /
    `command_failed`）；审批记录、会话历史与审批人通知使用同一判定，避免“已执行”被报成
    “执行失败”。证据：`tests/test_review_fixes.py`、`tests/test_pipeline.py`。
37. **审批结果未知与投递失败分离**：工具超时或取消时审批记录落 `consumed/unknown`
    （`execution_outcome_unknown`），审计写 `approval_execution_unknown`，并向发起人会话追加
    “结果未知、勿自动重试”，不再冒充确定失败；工具成功但结果回复投递失败时只记
    `approval_result_delivery_failed`，保留已成功的执行终态。证据：`tests/test_pipeline.py`。
38. **工具等待受请求总预算约束**：普通对话里的工具调用用 `asyncio.timeout_at(deadline)`
    等待，超时即中止后续工具与历史写回，并记 `request_timeout`；不再只在校验点检查剩余时间。
    证据：`tests/test_pipeline.py::test_tool_wait_is_cancelled_at_remaining_request_deadline`。
39. **FR-3 聊天导出/遗忘闭环**：真实发送者的显式命令通过 `memory_export/memory_forget`
    能力进入同一高风险审批链，模型 schema 隐藏且执行入口拒绝模型手工调用；SQL 同时约束
    当前助手库、来源主体和来源发送者，所有者也不扩大来源访问。导出包含已确认长期条目和待确认
    候选，每页一个完整条目、游标继续；仅私发给请求者，长 JSON 分段保留完整内容，逐段复核原
    权限，群/审批人/模型/共享历史不获正文；撤权或投递失败停止，审批保持已消费、不自动重试。
    遗忘在事务内擦除条目与关联候选正文，候选在审批期间被确认时也会处理提升后的记录；不存在和
    非本人使用同一口径。证据：`tests/test_memory_commands.py`（含来源隔离、模型伪造、审批重放、
    政策/绑定/generation 失效、长文本无截断、逐段撤权、投递失败、配额、候选确认并发）。

40. **shell 参数边界**（第 5.1 节的补充）：Landlock ABI 4 只约束文件打开，不约束 `stat`
    类元数据查询；复审实测 `ls -ln <同助手另一主体已知路径>` 会返回路径、权限、属主、大小与
    mtime，而 `cat` 同一路径仍由内核拒绝。因此 shell 增加执行前 argv 边界：按命令登记允许的
    短/长选项，文件操作数与携带路径的选项（`sort -o/--output`）解析为绝对路径后必须落在
    本主体工作区、本次私有临时目录或助手明确只读根内；未登记选项（如 `date -r`、`grep -f`、
    `ls -Z`）与越界/相对逃逸/符号链接指向外部一律拒绝，`pwd`/`uname` 不接受操作数，`date`
    至多接受一个受限文本操作数。窄复核又发现目录内已有外指链接时，`ls -F` 的目标分类后缀与
    `grep -R` 的错误差异仍泄漏少量目标元数据，因此这两个选项也从允许列表删除，包含隐式
    当前目录和组合短选项形式；`ls -l/-p/-R` 与不跟随链接的 `grep -r` 保留，并验证外部目标
    执行位/存在性变化不影响其输出。`-o` 目标在工作区内时仍交由内核只读规则拒绝，保持纵深防御。
    证据：`tests/test_shell_argument_boundary.py`（含直接/间接路径的完整审批链、选项启动前
    拒绝、保留选项的目标变化差分、另一助手、内部数据库、`..` 逃逸与允许命令仍可运行）。
41. **控制台全局所有者按钮**（第 7 节 UI 的补充）：`loadGlobalOwners()` 原先只渲染不返回，
    使添加/移除全局所有者在调用 PUT 前就报“服务端列表格式不符合约定”。现在返回服务端载荷，
    移除仍需本人确认；回归用 Node 提取真实函数 + 假 API 验证两条路径都实际发出 PUT、取消确认
    时不发 PUT。证据：`test_console_page.py::test_global_owner_buttons_reach_the_put_endpoint`。

42. **审批执行期间的撤权门控**（第 3.3 节第 8 步的落地）：审批通过后的工具执行若跨越了绑定、
     群/个人策略、会话 generation 或助手配置的变化，已完成的外部副作用仍保留 `consumed` 终态与
     `approved_tool_execution` / `approval_execution_unknown` 审计，但结果正文不再发往原主体、
     也不再写回旧会话；只向仍是该主体所有者的私聊投递不含工具正文的状态，且不回落原群。
     超时分支的结果未知写回走同一门控。证据：`tests/test_pipeline.py`
     （8 种授权变化 × success/failed/unknown 共 24 项，含终态、不重放与审计断言）。
43. **绑定修订号单调化**（第 4 节的补充）：解绑不再把修订号退回 0，而是保留 `binding:<key>`
     单调水位；`get_binding_state()` 在一致快照内同时返回当前绑定与单调修订号，未绑定状态也
     暴露该值。控制台从 `/api/bindings/state` 读取，写事务 CAS 与服务端 challenge 使用同一
     水位，因此“未消费确认 → 绑定 → 解绑 → 旧确认”一律 409。证据：
     `tests/test_pr1_admin_regressions.py`、`tests/test_console_page.py`。
44. **继承图完整性在写事务内校验**（第 3.2 节）：创建助手在 `BEGIN IMMEDIATE` 内解析完整有效
     父链（含深度与环）再插入，父助手并发停用不会产生活动孤儿；更新助手连同全部活动后代一起
     校验，避免把后代推到 17 层。继承解析改为单一 SQL 快照。管理 API 只解析目标及其活动后代，
     无关的历史坏配置不再阻塞对有效助手的编辑。证据：`tests/test_pr1_admin_regressions.py`。
45. **权限挑战只存载荷指纹**（第 4 节）：challenge 落库改为整份规范化 change 的 SHA-256，
     不再受 16 384 字符载荷上限约束；前端仍拿到完整 before/after 差异。100 000 字符提示词
     （含中文与 JSON 转义）可正常建 challenge 并确认，篡改任一字符仍 409。证据：
     `tests/test_pr1_admin_regressions.py`。
46. **受控 HTTP 地址回退与总预算**（第 5.2 节）：同一主机的全部已验证地址在一次总连接预算内
     依次尝试，DNS 解析与每次连接共用该预算，首次地址失败不再直接放弃；每次尝试前复核网络
     mode。httpcore 会把底层 `OSError` 映射为 `ConnectError`/`ConnectTimeout`，因此回退按实际
     异常类型捕获，而不是只捕 `OSError`。证据：`tests/test_http_resource_boundaries.py`。
47. **响应分配有界**（第 5.2 节的收紧）：工具与模型客户端统一走 `read_bounded_response`，
     请求显式 `Accept-Encoding: identity`，非 `identity` 编码在读取正文前拒绝，`aiter_raw`
     按剩余预算增量判断，超限立即停止并关闭流；不再先自动解压再检查大小。证据同上
     （16 MiB gzip 响应在 32 KiB 上限下峰值分配 < 1 MiB，且流未被读取）。
48. **精确 Principal 串行化**（第 3.3 节的补充）：会话串行锁从 128 条哈希条带改为
     `KeyedLockPool`——按精确 Principal 建条目、引用计数（含等待者）、空闲即回收、键数上限
     128；超限直接拒绝并审计 `principal_capacity`，不会阻塞无关主体或无限增长。证据：
     `tests/test_scheduling_isolation.py`（真实 dispatcher→pipeline 装配下的碰撞公平性、取消
     回收、同主体保序）。
49. **每 (bot, role) 串行替换**（第 3.1 节）：反向 WS 连接替换的串行化键收敛为
     `(bot_id, role)`（由允许列表与角色枚举构成的有限集合），全局连接锁只保护短更新；单个 Bot
     的取消清理不再阻塞其他 Bot 或同 Bot 的其他角色接入。证据：
     `tests/test_scheduling_isolation.py`。
50. **审批人状态通知投递失败审计**：发给所有者私聊的状态通知若因断连失败，普通完成、执行中
     撤权与结果未知分支均写 `approval_result_delivery_failed`，同时保留原有执行终态；通知 helper
     返回明确的投递结果，每个调用分支均处理失败。证据：`tests/test_pipeline.py`
     （`test_owner_notice_delivery_failure_is_audited_without_rewriting_the_execution`，
     success/failed/unknown × 保留/撤回授权，共 6 项，断言执行终态、投递审计、撤权无正文与不重放）。
51. **审批超时回写保持主体保序**：结果未知的会话标记、审计和状态通知仍在原 Principal 串行锁内
     完成，下一条消息才可加载历史，避免在未知标记尚未写入时再次请求同一操作。证据：
     `tests/test_scheduling_isolation.py::test_approval_timeout_history_is_written_before_next_origin_turn`
     （真实 runtime → 假 WS → dispatcher → pipeline，暂停结果回写时验证下一条消息等待，
     放行后模型历史含“结果未知、勿自动重试”）。
52. **并发关闭等待完整清理**：服务端 `close()` 用独立关闭锁串行化；后一个关闭调用等待前一次
     client 取消清理和 dispatcher 关闭结束，避免重复取消打断 handler 的 `finally`。证据：
     `tests/test_scheduling_isolation.py::test_concurrent_server_close_waits_for_one_complete_handler_cleanup`。

与需求的已知差距（未宣称完成的部分）：

- FR-3 只要求条数上限、TTL、来源、导出与删除；设计第 6.1 节额外提到的“会话压缩”未实现，
  这是设计扩展项而非需求书要求。
- 聊天导出/遗忘仅限可信入站身份匹配的本人、本来源主体的长期记忆与候选；共享短期历史和
  无可靠来源身份的旧记录仍由管理员处理。导出每页单独审批与计量，为即时视图而非跨页冻结快照；
  私聊多段投递中途失败或撤权可能只有部分内容已送达，审批仍消费，不自动重试。
- 遗忘清除当前长期条目与关联候选正文，不承诺擦除历史会话、旧备份或 SQLite 底层空闲页。
- 没有面向聊天用户的 DOCX 投递通道：文档生成后落在该主体工作区，由管理员渠道取用；
  未实现向群/私聊发送文件。
- 工作区容量是逻辑内容记账，不是文件系统块/元数据硬配额；同主机其他进程不受约束；
  崩溃遗留的私有临时目录最多 16 个，需要服务端维护清理；取消文件/命令工具会等待受墙钟
  上限约束的子进程结束。
- 助手配置接受 `sandbox_mode=danger-full-access` 以保持与需求字段兼容，但实现始终把写入
  限制在该主体 `workspace/` 与私有临时目录，不提供主机级全权限模式；这是有意的收紧，
  不是遗漏。
- OneBot 去重为进程内状态，多实例部署需要外部去重；重启后的短暂窗口可能重复处理消息。
- 工具参数统一受 64 KiB 上限约束，因此 `file_write` 单次写入实际是 64 KiB；工作区
  “单文件 ≤2 MiB”主要约束模板渲染产物。模板上传允许 8 MiB，但渲染产物仍受 2 MiB 单文件
  与 16 MiB 聚合限制，超大模板可能无法渲染。
- `writable_roots` 只接受空值；需求示例中的绝对路径可写目录未开放。`danger-full-access`
  与 `workspace-write` 等价（见第 11 节）。
- 未与真实 OneBot 实现、真实模型或真实 Word 打开效果联调；本机 `direct_isolated` 不可用。

测试矩阵映射与执行命令：

| 覆盖点 | 测试文件 |
|---|---|
| 身份、四层权限、所有者豁免边界 | `test_identity_policy.py` |
| 助手继承、绑定、政策、挑战 | `test_assistant_repository.py`、`test_admin.py` |
| 短期/长期记忆隔离与候选确认 | `test_memory_store.py`、`test_admin_extended.py` |
| 聊天侧本人来源导出/遗忘、审批与私发保密 | `test_memory_commands.py` |
| Landlock/seccomp 能力与拒绝 | `test_sandbox.py`、`test_seccomp.py` |
| 文件/命令/HTTP/配额内置工具 | `test_builtin_tools.py` |
| SSRF 地址类别与连接前校验 | `test_controlled_http.py` |
| 双重授权、审批状态机 | `test_tools.py`、`test_pipeline.py` |
| OneBot 解析、握手、投递 | `test_onebot.py`、`test_transport_security.py`、`test_app.py` |
| 审计哈希链与保留清理 | `test_storage_audit.py`、`test_admin_extended.py` |
| 固定规则/模板版本与渲染 | `test_rules.py` |
| 控制台页面与 CLI/模型响应 | `test_console_page.py`、`test_cli_responder.py` |
| 工作区容量、临时目录与命令只读 | `test_workspace_lifecycle.py` |
| 会话管理、审批过期与状态迁移审计 | `test_lifecycle_admin.py` |
| 复审回归（静音审批、绑定确认、政策收敛、文档门控等） | `test_review_regressions.py` |
| 调度并发、令牌映射、消息去重 | `test_onebot_hardening.py` |
| 复审修复（外发审批、拒绝审计、会话自愈、全局所有者、总时限、目标审计等） | `test_review_fixes.py` |
| 个人工具总禁用、旧库迁移、挑战单次消费 | `test_personal_tool_ban.py` |
| shell 参数/元数据边界、审批链跨主体路径 | `test_shell_argument_boundary.py` |
| 受控 HTTP 逐跳重定向与响应上限 | `test_controlled_http.py` |
| 地址回退、连接总预算、响应编码与分配边界 | `test_http_resource_boundaries.py` |
| 绑定 tombstone、继承事务、挑战指纹、控制台绑定编辑 | `test_pr1_admin_regressions.py` |
| 真实装配下的主体锁公平性、跨 Bot/角色重连隔离 | `test_scheduling_isolation.py` |

执行：`.venv/bin/pytest -q` 与 `.venv/bin/ruff check .`（全部使用临时目录与假传输）。

2026-11-29 首次全套与全仓复审记录（当时为未提交工作树）：

- `.venv/bin/python -m pytest -q -p no:cacheprovider`：585 passed，退出码 0；1 条
  FastAPI/Starlette TestClient 弃用警告。含本轮新增的 41 项聊天记忆命令用例。
- `.venv/bin/python -m ruff check .`：All checks passed，退出码 0。
- `git diff --check`：退出码 0（只覆盖受 Git 跟踪的差异，未跟踪 Python 文件由 ruff 另行检查）。
- `.venv/bin/python -m mimi.cli check`：Landlock ABI 4、文件/网络 Landlock 与 seccomp 可用；
  `direct_isolated_network=false`，该模式继续拒绝，不降级。
- 遗忘已确认候选时保留原 `decided_by/decided_at`，只在待确认候选转为拒绝时记录当前操作者；
  对应回归同时验证正文擦除与原审批来源保留。
- 未启动真实机器人/管理服务，未连接真实模型或生产；`data/` 为空，无提交、部署、发布或迁移执行。
- 全仓独立只读复审（子代理）结论：0 项 P1、2 项 P2，均已修复并补回归——shell 参数/元数据
  边界（第 11 节 40）与控制台全局所有者按钮（第 11 节 41）；修复后由主代理重跑全套验证。
- 复审同时确认：记忆命令能力为 `high_risk + chat_command_only`，模型 schema 隐藏且执行入口拒绝；
  导出/遗忘 SQL 同时限定助手私库、来源主体与真实发送者，所有者无跨来源豁免；导出仅发请求者
  私聊并逐段复核权限；遗忘与候选确认事务化；所有者仍受助手/运行时边界、审批与配额约束。

2026-11-29 提交前补充验证：

- 两项 P2 初修后全套测试为 606 passed；窄复核又复现了第 40 项中目录内符号链接的间接
  元数据渠道，现已删除 `ls -F` 与 `grep -R` 选项并补 9 项回归，合计 615 passed。
- `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q -p no:cacheprovider`：
  615 passed，1 条上述弃用警告，退出码 0，耗时 67.83 秒；全部在临时目录内执行，无跳过项。
- 定向四文件（shell 参数、控制台、内置工具、工作区生命周期）69 passed，退出码 0；
  `.venv/bin/python -m ruff check .` 与 `.venv/bin/python -m pip check` 均通过，退出码 0。
- 新增用例有效性：仅在独立 Python 进程内把 `F` / `R` 恢复到允许表，6 项启动前拒绝测试
  全部失败（pytest 返回 1，符合负向对照预期）；未修改磁盘上的实现，未运行真实外部操作。
- README 同步列出两项依赖 Node 的检查；本环境 Node v22.23.5，两项都实际执行。
- `date -d` 的 `TZ=` 文本仍有间接时区文件语义，跨主体读取依赖 Landlock；参数语法分类
  `_PLAIN` 不替代内核文件边界。

2026-11-29 本地独立审查（N3–N10）修复与验证记录：

- 原始报告、4 个最小复现脚本与续审材料均保存在本地忽略目录 `data/reviews/pr-1-785e8cb/`，不入库。
  报告结论为 1 项 P1（N3）+ 7 项 P2（N4–N10），本轮逐条复现后全部修复并补正式回归。
- 新增/修改测试：`tests/test_pr1_admin_regressions.py`（绑定 tombstone、继承事务、挑战指纹、
  控制台绑定编辑）、`tests/test_http_resource_boundaries.py`（地址回退、连接总预算、编码与分配边界）、
  `tests/test_scheduling_isolation.py`（真实装配下的锁公平性、跨 Bot/角色重连、超时回写保序与并发关闭）、
  `tests/test_pipeline.py`（24 项撤权矩阵 + 6 项通知失败审计）、`tests/test_console_page.py`（绑定表单行为）。
- 前次修复全套验证为 672 passed（216.37 秒）；续审补充第 50–52 项后重跑
  `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q -p no:cacheprovider`：
  679 passed、0 skipped、1 条既有 TestClient 弃用警告，退出码 0，78.75 秒；全部临时目录与假传输。
- `.venv/bin/python -m ruff check --no-cache .` → All checks passed；`.venv/bin/python -m pip check`
  → No broken requirements found；`git diff --check` → 退出码 0。
- `.venv/bin/python -m mimi.cli check` → Landlock ABI 4、文件/网络 Landlock 与 seccomp 均可用，
  `direct_isolated_network=false`，该模式继续拒绝，不降级。
- 负向对照：此前独立进程内静默吞掉通知失败时，`approval_result_delivery_failed` 计数归 0；
  本次通知失败矩阵在补齐遗漏前为 4 failed / 2 passed，第 51–52 项新增回归在修复前均失败，
  修复后相关五文件整合测试为 142 passed，退出码 0，8.79 秒。
- 此前子代理独立只读复核（N3–N6）四项均 Closed；通知审计退化及续审发现的遗漏均已修复并补测。
  本次 N7–N10 独立复核均 Closed：HTTP 148 项定向测试通过；并发/审批/接入 142 项定向测试
  通过（8.82 秒），第 51–52 项审查中新发现的问题已独立重测关闭。最终受审源码与测试哈希稳定，
  完整复核材料仅保留本地。
- 未启动真实机器人/管理服务，未连接真实模型或生产；`data/` 仅含本地审查材料，未合并、部署、
  发布或执行真实数据迁移。

2026-11-30 CI 与进程验收记录：

- 新增 GitHub Actions 工作流与真实 CLI 子进程验收；GitHub 托管 runner 首次运行暴露沙箱可移植性缺陷：
  文件工具在 hostedtoolcache Python 下重新 exec 解释器时只读根不含其
  `base_prefix/lib`，子进程因 `ModuleNotFoundError: No module named 'encodings'` 失败
  （本地标准库位于已放行的 `/usr/lib`，未暴露）。修复为运行时只读根按当前解释器的
  `sys.prefix` 与 `sys.base_prefix`/`base_exec_prefix` 的 `lib` 计算，并补
  `test_runtime_roots_follow_a_non_system_interpreter` 回归；该只读根只影响子进程可见性，
  不扩大模型可选择的 shell/文件路径（仍由各工具根校验）。
- 远端首次 CI 失败与本地修复后的复跑结果均保留在本地审查记录
  `data/reviews/ci-process-acceptance-2026-11-30/review.md`，不入库；未接真实 Bot/模型或生产。
