# CI 与本地进程验收设计

日期：2026-11-30。基线：`main@bacd5e16d1368a2f5c5f50f566a900b2a07ac46a`。

## 已确认的目标与范围

用户已确认优先完成「CI 自动检查」和「临时数据的本地完整验收」，并授权验证后直接提交、推送。
本轮沿用该范围，不接真实 Bot、真实模型或生产，不部署、不发布、不迁移真实数据。

验收目标是补足此前主要使用内存 WebSocket 与 TestClient 的边界：真实 CLI 子进程、回环 HTTP、
真实反向 WebSocket 帧、API echo、重连、SIGTERM 清理、重启后的持久状态。

## 方案选择

采用一个 GitHub Actions 验证任务，以及 pytest 中的本地进程验收。
不新增常驻演示服务，不引入浏览器自动化框架，不给生产 CLI 添加「跳过认证／关闭沙箱／假模型」开关。
现有 679 项隔离测试继续运行；进程验收是补充，不替代原有权限和内核边界测试。

### CI

- 触发 push、pull_request 和手动运行；同一 ref 的旧运行可取消。
- 固定 Ubuntu 24.04、Python 3.12、Node 22，创建 `.venv` 安装项目与开发依赖。
- 官方 checkout/setup Actions 固定到已核验的完整提交 SHA；工作流仅有 contents: read 权限，
  checkout 不保留 Git 凭据，不读取项目密钥。
- 检查依赖、ruff、Landlock 文件／网络约束与 seccomp 能力，然后执行完整 pytest（含进程验收）。
- 解析 pytest JUnit 结果，出现跳过项即失败，不通过缩减测试规避环境缺陷。
- CI 不部署、不发包，也不上传审查报告或运行数据。

### 本地进程验收

- 测试父进程分配临时目录、回环端口和随机测试令牌；子进程环境不继承 MIMI 配置或代理。
- `serve-admin` 使用未经替换的生产 CLI；通过真实 API 初始化、登录、配置并检查同源与认证边界。
- 完整 `serve` 使用仅位于 tests 的启动器。唯一替换点为 CompatibleResponder 构造时的 HTTP transport，
  返回确定性的 OpenAI 兼容响应；仍使用真实 responder 的配置验证、请求编码、响应解码、工具循环、
  network_mode 检查和 CLI lifespan。测试端点为保留的 `.invalid` 域名，不进行 DNS 或外网访问。
- 模拟 OneBot 通过真实回环 WebSocket 连接，携带随机 Bearer、X-Self-ID 和 Universal 角色；
  接收实际发送 API，并回送匹配 echo 的成功响应，验证消息最终投递和历史写回。
- 业务流程通过管理 API 创建两个助手；两个群共享一个助手，另一个群绑定第二助手，私聊独立。
  验证人格与短期会话隔离、长期记忆候选确认及共享、成员限制不影响他人。
- 高风险操作采用真实只读 `shell` 工具，经所有者私聊引用审批卡后执行；验证审批前不执行、
  审批后完成、重放不再次执行及审计哈希链。
- 固定规则与 DOCX 模板经上传、哈希确认激活，再由聊天任务调用真实渲染／文件沙箱。
  打开产物检查内容、样式与版本记录；不声称通过 Word 视觉验收或实现聊天文件发送。
- 验证断开后重连、服务 SIGTERM、端口释放、重启后的配置／会话持久性；补在途请求取消验收。
- 每次等待均有期限；失败显示子进程日志，finally 总会停止已创建的子进程／连接。

## 验证和完成标准

1. 进程验收能独立运行，使用 `.venv/bin/python -m pytest -q tests/test_process_acceptance.py`。
2. 全套 pytest 无跳过、ruff 与 pip check 通过；本地证据与运行数据保持不入库。
3. 检查改动的认证、网络、生命周期边界，独立只读复核新增范围并修复可重现问题。
4. 更新 README 的运行说明及已获授权的直接推送约定。
5. 提交并推送 main，读取对应 GitHub Actions 结果；如远端环境异常，按实际日志修复后重跑。

## 保留的边界

本轮模拟模型 transport 不验证真实 DNS/TLS/SSRF 连接；这些由既有受控 HTTP 测试覆盖。
管理页面仍不做真实浏览器点击或 Word 视觉检查。真实 OneBot／模型联调需另行安排测试环境。
