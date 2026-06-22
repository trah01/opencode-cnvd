# 模型分配与安全边界

当前只使用四类模型：

- `deepseek/deepseek-v4-flash`
- `deepseek/deepseek-v4-pro`
- `sub2apapi/gpt-5.4`
- `sub2apapi/gpt-5.5`

如果你的 OpenCode provider 使用不同模型 ID，只替换 `opencode.example.jsonc` 中的 model 字符串，不改变角色边界。

## 分配原则

- DeepSeek Pro：技术推理、渗透测试计划、漏洞验证、漏洞检测 MCP 操作。
- DeepSeek Flash：低成本资产整理、公开信息收集、CVE 线索初筛、campaign 巡检。
- GPT-5.5：边界审查、脱敏报告、管理层摘要，不接触扫描执行和 payload。
- GPT-5.4：审计记录、风险分类、流程一致性检查，不接触扫描执行和 payload。

## GPT 使用边界

GPT agent 只处理合规、审计、脱敏摘要和报告结构，不参与以下任务：

- 不调用漏洞检测 MCP。
- 不执行 bash。
- 不生成、改写或优化 payload。
- 不给出绕过、利用、后渗透、持久化、横向移动、凭据访问步骤。
- 不处理可直接复用的攻击命令。
- 不接收原始敏感响应、Cookie、Token、私钥、账号密码或未脱敏数据。

需要给 GPT 的材料应先由 DeepSeek agent 转换成脱敏摘要，例如：

- 目标：用资产编号或域名摘要，不给批量目标清单。
- 请求：只给方法、路径类型、参数名，不给完整 payload。
- 响应：只给状态码、行为差异、错误类别，不给敏感正文。
- 证据：只给结论性证据摘要，不给可攻击复用的细节。

## 推荐角色分配

| Agent | 模型 | 原因 |
|---|---|---|
| `cnvd-chief` | `deepseek/deepseek-v4-pro` | 总规需要理解技术路径，但会接触测试目标和调度决策。 |
| `scope-governor` | `sub2apapi/gpt-5.5` | 只做授权、合规和边界判断，不做执行。 |
| `asset-collector` | `deepseek/deepseek-v4-flash` | 被动信息收集和归类，成本优先。 |
| `attack-surface-analyst` | `deepseek/deepseek-v4-pro` | 需要技术推理和漏洞路径判断。 |
| `cve-researcher` | `deepseek/deepseek-v4-flash` | 公开信息检索、版本线索和初筛。 |
| `mcp-cnvd-operator` | `deepseek/deepseek-v4-pro` | 唯一可操作漏洞检测 MCP 的专门角色。 |
| `campaign-monitor` | `deepseek/deepseek-v4-flash` | 周期性巡检、状态整理、缺口发现。 |
| `pentest-engineer-1` | `deepseek/deepseek-v4-pro` | 渗透测试工程师实例 1，可按需要替换为不同模型。 |
| `pentest-engineer-2` | `deepseek/deepseek-v4-flash` | 渗透测试工程师实例 2，可按需要替换为不同模型。 |
| `pentest-engineer-3` | `deepseek/deepseek-v4-pro` | 渗透测试工程师实例 3，可按需要替换为不同模型。 |
| `vuln-validator` | `deepseek/deepseek-v4-pro` | 复现、误报排除和影响判断。 |
| `audit-engineer` | `sub2apapi/gpt-5.4` | 只做审计结构化和风险分类。 |
| `report-engineer` | `sub2apapi/gpt-5.5` | 只处理脱敏后的报告素材和修复建议。 |

## 触发规则

- 任何会产生请求、扫描、验证、payload、工具调用的任务，都交给 DeepSeek。
- 任何需要安全边界、审计一致性、报告表达的任务，可以交给 GPT，但必须输入脱敏材料。
- 如果任务同时包含技术执行和报告整理，先由 DeepSeek 完成执行与脱敏，再交给 GPT。
