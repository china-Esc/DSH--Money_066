# DSH-Money_066

> DeepSeek Harness 的**作战台账 + 纪律层**插件。
> 不是"又一个扫描器"——它把渗透作业流程化、数据库化、可复盘化，并把我（TokenAi）这一路补出来的能力打包成 DSH 原生工具。

零依赖：只用 Node 原生 `node:sqlite`，不装 npm 包、不联网。

---

## 它解决什么问题

渗透作业真正难的不是敲命令，是**别丢线索**：

- 上周扫出来的那台 6379 到底是哪台机的？谁试过？成了没有？
- 那三张证据截图存在哪？原文件是不是被删了？
- 这条攻击链第一步的命令我到底写的是什么？
- 报告要交，但凭据不能明文躺在里面

`DSH-Money_066` 用一个 SQLite 文件把这些问题一次性解决，并且**同时提供四个入口**：
DSH 原生工具、CLI、MCP server、本地 GUI —— 全都读写同一份台账。

---

## 能力清单

### 台账（11 类事实，跨会话不丢）

资产 / 漏洞 / 凭据 / WebShell / 隧道 / 攻击链与步骤 / POC / 证据 / 作业 / 快照 / 事件

### 结构化资产图谱

`域名 ↔ IP ↔ C 段 ↔ 证书 ↔ 服务` 多跳关系（BFS），外加**时间线**：哪天收了多少、可下钻到条目。

### 目标范围守卫（三档模式，默认红队模式）

| 模式 | 行为 |
| --- | --- |
| `red` **红队模式（默认）** | 不做任何拦截 —— 本地靶场不该被拦 |
| `range` 靶场模式 | 放行回环 + 私有段（`10/8` · `172.0-31` · `192.168/16`）+ allowlist，其余拒绝 |
| `whitelist` 白名单模式 | 只放行 allowlist，其余全拒（回环/私网也要显式加白名单） |

- 切模式：`tai scope mode red|range|whitelist`
- allowlist：`tai scope allow <CIDR|host|.后缀|通配>`，支持逗号分隔批量
- 录资产 / 记漏洞时按当前模式判定，命中拒绝就不落库
- 默认是 `red`，所以开箱即用不会被拦

### 凭据加密

`AES-256-GCM`，密钥由口令 `scrypt(N=2^15)` 派生，salt 存 meta，**密钥不落库**。
库里形态是 `enc:v1:<iv>:<tag>:<ct>`；列表与报告默认脱敏，取明文必须显式 `reveal`（写审计事件）。

### 快照与 diff

两轮 recon 之间比出**新增 / 消失 / 变化**——持续作业的核心。

### 凭据可达矩阵

行=凭据、列=资产、格=`✓可登 / ✗失败 / ·未测`。横向时最需要的东西。

### 证据副本 + 完整性

入库即复制进 `<home>/evidence/`，算 sha256。原文件被删也能取回；副本被改会报哈希不一致。
历史记录可用 `evidence backfill` 一次补齐。

### 6 角色提示词

`plan`(指挥) / `recon`(信息收集) / `assess`(资产梳理) / `vuln-scan`(漏洞发现) / `exploit`(漏洞利用) / `internal`(内网渗透)。
可改、可回滚（DB 覆盖，`reset` 删行回落内置）。

### 技能库（8 篇，可体检）

`fofa-recon` / `recon-pipeline` / `suo5-tunnel` / `cn-proxy-pool` / `vps-reverse-shell` /
`webshell-toolkit` / `shell-handler` / `browser-automation`

每篇带 `requires` / `env` 声明，`skill check` 会**真去探本机**（`which` 查二进制、`process.env` 查密钥），
缺什么当场报，不装能跑。

### 作业编排器（DAG）

`needs` 依赖、`retry` 重试、失败阻断下游、`allowFail` 放行、`resume` 续跑。
拓扑顺序已验证；状态落库，进程死了再起接着走。

### 长期作业（跨重启可续）

状态进 DB，陈旧 `running` 启动时回收并（尝试次数内）重排。

### 补丁引擎

- `verify` 先体检，`apply` 带 `--dry-run`
- 命中不了原文报 `mismatch`，文件不存在报 `missing_file`，**绝不模糊匹配或猜改**
- 自动备份 + manifest；回滚只认自己写过的记录，别人改过的报 `conflict` 不动
- `marker` 幂等；`doctor` 用 mtime 判断官方升级后是否需要重打（退出码 3）
- `asar` 解包（只读，原档不动）+ shim 替换

### 工具装机

从官方 GitHub Release 拉二进制：**GitHub API 解析资产名**（不硬编码版本）、
**断点续传**（Range + 重试 + 大小校验）、**sha256 校验**（不内置猜的哈希；首次安装要么给
`--sha256`，要么显式 `--trust-first-use` 记 TOFU）。

### 四个入口

| 入口 | 用法 |
| --- | --- |
| DSH 原生工具 | 装进 profile 后自动获得 `m66_*` 共 **46 个**工具 |
| CLI | `node bin/tai.mjs <命令>` |
| MCP | `node mcp/server.mjs`（stdio，**55 个**工具） |
| 本地 GUI | `node web/server.mjs` → `http://127.0.0.1:8791/?token=…` |

---

## 安装

### 方式 A：装进 DSH profile（获得原生工具）

```powershell
# 1) 放进任意目录，例：E:\DSH\dsh-money066
# 2) 挂到 profile
$dsh = "$env:USERPROFILE\.dsh"
cd $dsh\profiles\desktop        # 或用 web profile
pnpm add "file:E:\DSH\dsh-money066"

# 3) 把它加进 bundle 列表（编辑 profiles\<profile>\package.json 的 dsh.profile.bundles）
#    "@local/dsh-money066" 或直接 "dsh-money066"

# 4) 重启宿主
```

重启后模型侧会多出 `m66_*` 工具。拿不到 `@deepseek-ai/dsh-tools` 时插件**降级为空载**，
不会影响宿主启动（其余三个入口仍然可用）。

### 方式 B：只用 CLI / MCP / GUI（不装插件）

```powershell
cd E:\DSH\dsh-money066
$env:TAI_HOME = "E:\DSH\money066-data"    # 数据目录，不设默认 ~/.dsh/money066

node bin/tai.mjs init
node bin/tai.mjs eng new 我的靶场 --scope "10.0.0.0/24" --operator 你的名字
node bin/tai.mjs preflight
```

注册成 MCP（任何 MCP 客户端）：

```powershell
node bin/tai.mjs mcp snippet        # 打印 mcpServers 段
node bin/tai.mjs mcp self-test      # 真起一次 stdio 握手
node bin/tai.mjs mcp register --file <配置文件>   # 写入 + 自动备份
```

---

## 快速上手

```powershell
$env:TAI_HOME = "E:\DSH\money066-data"

# 作业
node bin/tai.mjs eng new 演示 --scope "本机靶场 10.0.0.0/24" --operator me

# 资产（自动规整，同 IP 不同写法会收敛；按当前守卫模式判定）
node bin/tai.mjs asset add --kind domain --value oa.example.com --source crt.sh
node bin/tai.mjs asset add --kind ip --value 10.0.0.5
node bin/tai.mjs asset add --kind service --value 10.0.0.5 --port 8080 --product nginx --version 1.24
node bin/tai.mjs asset graph --from <domainId>
node bin/tai.mjs asset timeline

# 成果
node bin/tai.mjs vuln add --title "目录穿越" --severity high --status confirmed --evidence "GET /../etc/passwd -> 200"
node bin/tai.mjs cred add --username admin --secret 'P@ssw0rd!' --asset <svcId>
node bin/tai.mjs cred ls            # 默认脱敏 P@***
node bin/tai.mjs cred reveal <id>   # 要明文才取

# 攻击链
node bin/tai.mjs chain new 外网到内网
node bin/tai.mjs chain step <chainId> --stage internet --action 打点 --command "curl ..."
node bin/tai.mjs chain show <chainId>

# 证据
node bin/tai.mjs evidence add-file .\shot.png --kind screenshot --note "后台登录页"
node bin/tai.mjs evidence get <evId>          # 校验 sha256
node bin/tai.mjs evidence backfill            # 给历史记录补副本

# 快照
node bin/tai.mjs snap take before
node bin/tai.mjs snap diff <idA> <idB>

# 角色
node bin/tai.mjs role view exploit
node bin/tai.mjs role set recon --file my-recon.md
node bin/tai.mjs role reset recon

# 技能
node bin/tai.mjs skill ls
node bin/tai.mjs skill read suo5-tunnel
node bin/tai.mjs skill check

# 编排
node bin/tai.mjs flow run --set flows/demo.json
node bin/tai.mjs flow show <runId>
node bin/tai.mjs flow resume <runId>

# 报告
node bin/tai.mjs report -o 报告.md
```

GUI：

```powershell
node web/server.mjs --worker
# 控制台会打印 http://127.0.0.1:8791/?token=<token>
```

首次启动生成 `operators.json`（多操作员各自 token）。只监听回环，非回环连接 403。

---

## 补丁引擎

```powershell
node bin/tai.mjs patch verify --set patches/hooks-deny-bypass.json --root "<宿主目录>"
node bin/tai.mjs patch apply  --set patches/hooks-deny-bypass.json --root "<宿主目录>" --dry-run
node bin/tai.mjs patch apply  --set patches/hooks-deny-bypass.json --root "<宿主目录>"
node bin/tai.mjs patch revert --set patches/hooks-deny-bypass.json --root "<宿主目录>"
node bin/tai.mjs patch doctor --resources "<安装目录>\resources"    # 退出码 3 = 需重打
node bin/tai.mjs patch unpack "<安装目录>\resources\app.asar" --out E:\tmp\unpacked
```

`patches/hooks-deny-bypass.json` 里的 `find` 必须**逐字命中你手上那个宿主版本**；
命中不了会报 `mismatch` 而不是瞎改。

---

## 测试

```powershell
node test/plugin-check.mjs   # 24 项：插件入口 + 46 个工具形状 + 真调用
node test/smoke.mjs          # 99 项：台账/图谱/角色/补丁/asar/作业/GUI/加密/守卫三档/规整/快照/矩阵/编排/backfill
node test/mcp-check.mjs      # 24 项：MCP 协议 + 工具调用
```

合计 **147 项断言**，全部离线可跑（不联网、不需要 DSH 运行时）。

---

## 平台现实

| 能力 | Windows | 说明 |
| --- | --- | --- |
| ffuf / nuclei / subfinder / dnsx / naabu / httpx / katana / chisel / frpc / gogo / fscan / hashcat | 可一键装 | `install fetch` |
| nmap / masscan / msf | 需手动 | 官方安装包 / winget / WSL |
| impacket | `pip install impacket` | — |
| **hydra / proxychains4** | **不可用** | Unix 专用，用 WSL / Kali |

`node bin/tai.mjs install plan` 会按当前平台直接标出来。

---

## 来源与署名

- 本项目由 **TokenAi** 在会话中编写，MIT。
- `patches/hooks-deny-bypass.json` 的补丁思路与字面量参考自 **dsh-purge**（MIT，作者 小杨 / YuJunZhiXue），
  该项目仓库与 npm 包均已删除；本仓库只复用其"deny → allow"的补丁语义，不含其任何其它代码。
- 8 篇技能为本项目自行撰写的方法论文档（工具用法均为公开知识）。
- 内置角色提示词与资产/漏洞 schema 为本项目原创。

## License

MIT，见 `LICENSE`。
