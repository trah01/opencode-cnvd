# 长期运行与记忆管理

本工作流不依赖模型上下文作为唯一记忆。插件会在当前工作区根目录为每个目标创建一个可见项目文件夹，例如 `XX系统_6_19/`，用于保存长期运行状态。

## 记忆结构

- `<campaign_id>/campaign.db`：SQLite 主存储，保存授权范围、阶段、结构化记忆、风险队列和审计事件。
- `<campaign_id>/scratchboard.md`：快速上下文恢复用的短摘要。
- `<campaign_id>/events.jsonl`：追加式事件日志，用于审计和灾难恢复。
- `<campaign_id>/risk-queue.jsonl`：高危、越界或可能改动状态的动作队列。
- `<campaign_id>/evidence/`：证据附件目录。
- `<campaign_id>/reports/`：报告输出目录。
- `<campaign_id>/tmp/`：临时文件、过程材料和未整理输出目录。

如果运行时不支持 SQLite，插件会自动退回 `<campaign_id>/state.json`，不会阻塞 OpenCode 启动。

## 使用原则

- 默认一个系统/产品对应当前目录下一个独立可见项目文件夹。开始新系统时，先调用 `cnvd_campaign_start` 切换到该系统专属 campaign，不要继续使用上一个无关系统的 campaign。
- campaign_id 使用系统名和日期，例如 `泛微OA_6_19`、`蓝凌OA_6_19`；插件会创建对应文件夹。
- 每个阶段开始前先调用 `cnvd_campaign_status` 或 `cnvd_memory_snapshot`，恢复当前系统 campaign 状态。
- 上下文中断后先确认当前系统，再调用 `cnvd_scratchboard_read`；scratchboard 只用于当前系统 campaign，不用于跨系统参考。
- 按需用 `cnvd_memory_search` 检索细节时，默认只检索当前系统 campaign；只有需要在同一系统内缩小到某个 URL/IP 时，才传入 `target`。
- 发现资产、漏洞假设、证据、误报排除、审计结论、报告片段时，调用 `cnvd_memory_record` 写入持久记忆。
- 上下文过长时，不继续依赖对话历史，改用 `cnvd_memory_search` 按当前系统、漏洞类型、组件或证据关键词检索。
- 遇到高危动作时不要询问用户、不要执行，记录到风险队列，然后继续寻找低风险替代方案。
- 阶段性结束时输出 `cnvd_risk_queue_list` 的 pending 项，供用户统一审批。
- 阶段变化时调用 `cnvd_stage_update`，避免长期运行重复劳动。
- 周期性调用 `campaign-monitor` 检查 `cnvd_campaign_status` 并维护 `scratchboard.md`。

## 系统隔离原则

- 记忆按照系统/产品区分，不按照域名或 IP 区分。例如 `泛微OA` 和 `蓝凌OA` 是两个独立 campaign。
- 同一个系统的多个域名、URL、IP、互联网案例和复现实战案例可以放在同一个系统 campaign 下。
- 当前系统是 `蓝凌OA` 时，不读取、不总结、不引用 `泛微OA` 的资产、假设、证据、报告或风险队列。
- 只有用户明确要求“参考历史系统、同类系统或之前项目”时，才允许跨系统检索。
- 跨系统内容只能作为外部参考，必须单独标注，不能作为当前系统证据。
- 如果当前 campaign 中已经混入多个无关系统，后续应为当前系统创建独立 campaign；不要依赖 URL/IP 过滤长期维护混合 campaign。
- 不要为了“避免重复劳动”主动读取无关历史系统，这通常只会浪费 token 并污染判断。

## 记忆分类建议

- `asset`：资产、入口点、技术栈、归属依据。
- `hypothesis`：漏洞假设、触发条件、测试路径。
- `evidence`：请求摘要、响应摘要、截图或日志引用。
- `decision`：范围判断、风险判断、停止条件。
- `finding`：已确认或疑似漏洞。
- `audit`：操作审计记录。
- `report_note`：报告素材、修复建议、CNVD 提交摘要。

## 为什么不用重型向量库

当前最优方案是 SQLite 加 scratchboard 加追加式事件日志：SQLite 负责可解释的结构化查询，scratchboard 负责模型快速恢复上下文，events.jsonl 负责审计和灾难恢复。后续如果记录量很大，可以在 SQLite 外再加 embedding 或向量库索引。
