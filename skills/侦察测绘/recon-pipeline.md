---
name: recon-pipeline
category: 侦察测绘
requires: [subfinder, dnsx, httpx]
summary: subfinder→dnsx→naabu→httpx→katana 一条命令串起来，域名面 → 端口面 → URI 面，结果直进 tai 台账
---

# recon-pipeline —— 信息收集流水线

## 为什么要有这一篇

单点工具谁都会敲。真正拉开差距的是**把五步串成一条流水线并自动落库**：
域名面（subfinder）→ 解析面（dnsx）→ 端口面（naabu）→ HTTP 面（httpx）→ URI 面（katana）。
每一步的输出都是下一步的输入，中途不落地、不手工搬。

## 前置体检

```powershell
node E:\DSH\tai-kit\bin\tai.mjs preflight --only subfinder,dnsx,naabu,httpx,katana
```
缺的装：
```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
```

## 五步流水线

```bash
#!/usr/bin/env bash
set -euo pipefail
T=example.com
O=./recon-$T
mkdir -p "$O"

# 1) 子域：被动源为主，-all 会开全量源（慢但全）
subfinder -d "$T" -all -silent -o "$O/subs.txt"

# 2) 解析：只保留真的解析成功的，A/AAAA/CNAME 全要
dnsx -l "$O/subs.txt" -a -aaaa -cname -resp -silent -o "$O/dns.txt"
awk '{print $1}' "$O/dns.txt" | sort -u > "$O/alive-hosts.txt"

# 3) 端口：先打常见 Web 端口（快），再补全端口（慢）
naabu -l "$O/alive-hosts.txt" -p 80,443,8080,8443,8000-8100,9000,9090,3000,5000,7001,8888 \
      -silent -o "$O/ports-web.txt"
naabu -l "$O/alive-hosts.txt" -top-ports 1000 -silent -o "$O/ports-top.txt"

# 4) HTTP 面：状态码/标题/技术栈/CDN/证书一次拿全
httpx -l "$O/alive-hosts.txt" -ports 80,443,8080,8443 -silent \
      -status-code -title -tech-detect -web-server -cdn -tls-grab -follow-redirects \
      -json -o "$O/http.jsonl"

# 5) URI 面：从活着的站点爬参数和接口（限深，别把目标爬挂）
awk -F'"' '/"url"/{print $4}' "$O/http.jsonl" | sort -u > "$O/urls.txt"
katana -list "$O/urls.txt" -d 2 -jc -kf all -silent -o "$O/uris.txt"
```

## 关键参数为什么这么选

| 步骤 | 参数 | 理由 |
| --- | --- | --- |
| subfinder | `-all` | 默认只跑少量源。要全就得接受它慢；先跑默认快速过一轮，再 `-all` 补 |
| dnsx | `-a -aaaa -cname -resp` | 只留活的，把 CNAME 留着（找云资产和接管点用得上） |
| naabu | 先 `-p` 常见端口再 `-top-ports 1000` | 分两轮：Web 端口秒出结果先干活，全端口在后台慢慢跑 |
| httpx | `-cdn -tls-grab` | `-cdn` 标出 CDN 后面的（打它没意义）；`-tls-grab` 拿证书 CN/SAN，可横向扩子域 |
| katana | `-d 2 -jc` | 深度 2 够了；`-jc` 解析 JS 里的端点（SPA 必开）；`-d` 再大会指数膨胀 |

**噪声控制**：`naabu` 的 `-rate` 默认已经不低，对生产目标加 `-rate 500`；
`katana` 上 `-timeout 10 -retry 1`，别让慢接口卡死。

## 结果进台账

```js
// ingest-httpx.mjs
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
const tai = (a) => JSON.parse(execFileSync('node', ['E:/DSH/tai-kit/bin/tai.mjs', ...a, '--json'], { encoding: 'utf8' }));

const lines = fs.readFileSync(process.argv[2], 'utf8').split('\n').filter(Boolean).map(JSON.parse);
const ipCache = new Map();
for (const h of lines) {
  const ip = h.host;                                  // httpx 的 host 字段是 IP
  if (!ipCache.has(ip)) ipCache.set(ip, tai(['asset', 'add', '--kind', 'ip', '--value', ip, '--source', 'recon-pipeline']));
  const ipRow = ipCache.get(ip);
  const svc = tai(['asset', 'add', '--kind', 'service', '--value', ip, '--port', String(h.port),
    '--banner', h.webserver || '', '--product', (h.tech || []).join(','), '--title', h.title || '',
    '--source', 'recon-pipeline']);
  tai(['link', ipRow.id, svc.id, 'hosts']);
  for (const cn of (h.tls?.subject_cn || [])) {
    const cert = tai(['asset', 'add', '--kind', 'cert', '--value', 'CN=' + cn, '--source', 'tls-grab']);
    tai(['link', cert.id, svc.id, 'cert_for']);
  }
}
console.log('ingested', lines.length);
```

```powershell
node ingest-httpx.mjs .\recon-example.com\http.jsonl
node E:\DSH\tai-kit\bin\tai.mjs asset graph
node E:\DSH\tai-kit\bin\tai.mjs asset stats
```

## 收口判据

- `asset stats` 里 C 段分布和预期一致，没有把 CDN 段混进来
- 每个 service 都有 banner 或 product（没有的话下一步没法定向）
- 证书节点连出了**预期之外的旁站** → 那是最容易出货的地方
- 拿 `uris.txt` 去喂 `tai skill read dir-bruteforce`，把参数面扩成路径面
