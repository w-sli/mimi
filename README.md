# mimi — 多主体 AI 助手

从 Mohobot 派生的独立项目，目标是实现「Bot / Assistant / Principal」三层模型：
Bot 只负责消息接入，Assistant 是人格、记忆与能力边界的实体，群和私聊用户作为
Principal 绑定 Assistant，群成员仅用于逐条消息的权限限制。

## 现状

项目骨架阶段，尚未导入实现代码。

- 需求：[docs/requirements](docs/requirements)
- 设计：[docs/design/多主体AI助手_架构构思稿_v0.1.md](docs/design/多主体AI助手_架构构思稿_v0.1.md)
- 接手步骤：[docs/新仓库工作区切换指南.md](docs/新仓库工作区切换指南.md)

## 规划中的目录

| 目录 | 用途 |
|---|---|
| `src/mimi/` | 实现代码（待从 Mohobot 派生并重构） |
| `tests/` | 回归测试 |
| `config/` | 配置示例；本地配置不入库 |
| `scripts/` | 运维与辅助脚本 |
| `data/` | 运行时数据，不入库 |

## 约定

- 只以 `main` 发布；改动走分支 → PR → 审查。
- 不提交密钥、本地配置、运行数据与日志。
- 导入上游代码时保留来源、版权与各目录自身的许可证。
