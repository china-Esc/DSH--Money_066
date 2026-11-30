---
name: fofa-recon
category: 侦察测绘
requires: [node]
env: [FOFA_KEY]
summary: FOFA API 批量测绘，内置单线程限速 + 指数退避，防 45012 超频封禁；结果直接进 tai 台账
---

# fofa-recon —— FOFA API 批量测绘

## 什么时候用

拿到单位名 / 域名 / 证书 / 特定指纹（如 `app="用友-UFIDA-NC"`），需要把目标在互联网上的暴露面一次性铺开时。
**先 FOFA 再主动扫描**：能省掉大量无谓的端口探测和封 IP 风险。

## 关键约束（不遵守就是这个技能最难的部分）

| 项 | 值 |
| --- | --- |
| 免费版配额 | 10,000 条/月 |
| 免费版速率 | **1 请求/秒** |
| 超频错误码 | `45012`（触发后要等，硬重试只会延长封禁） |
| 会员版 | 速率更高，`size` 上限 10,000 |

**必须单线程 + 固定间隔 ≥ 1.2s + 指数退避**。并发请求是这个 API 最常见的事故来源。

## 查询语法速查

```
domain="example.com"                  子域（含根域）
host="oa.example.com"                 精确主机
ip="10.0.0.5"                         精确 IP
ip="10.0.0.0/24"                      C 段
cert="example.com"                    证书内容（找同证书的旁站，最好用）
cert.is_valid=true && cert="example"  只看有效证书
title="后台管理"                      页面标题
body="Powered by XXX"                 正文特征
header="Server: nginx"                响应头
app="用友-UFIDA-NC"                   产品指纹（FOFA 的资产规则库）
protocol="redis"                      协议
port="6379"                           端口
&& / || / != / =~                     逻辑组合；=~ 是正则
```

组合示例：

```
domain="example.com" && (port="8080" || port="8443") && country="CN"
cert="example.com" && cert.is_valid=true
app="致远OA" && country="CN"
```

## 调用（带限速与退避）

```js
// fofa.mjs —— node fofa.mjs 'domain="example.com"' [页数]
const KEY = process.env.FOFA_KEY;
if (!KEY) { console.error('缺 FOFA_KEY'); process.exit(1); }

const q = process.argv[2];
const pages = Number(process.argv[3] || 1);
const SIZE = 100;
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function once(page) {
  const qbase64 = Buffer.from(q, 'utf8').toString('base64');
  const url = `https://fofa.info/api/v1/search/all?key=${KEY}&qbase64=${encodeURIComponent(qbase64)}`
    + `&size=${SIZE}&page=${page}&fields=host,ip,port,protocol,title,domain,server,icp,cert`;
  for (let attempt = 0; attempt < 5; attempt++) {
    const r = await fetch(url);
    const j = await r.json();
    if (j.error === false) return j;
    if (j.errmsg && /45012|请求.*频繁|frequent/i.test(j.errmsg)) {
      const wait = 3000 * 2 ** attempt;            // 3s → 6s → 12s → 24s → 48s
      console.error(`[45012] 退避 ${wait}ms（第 ${attempt + 1} 次）`);
      await sleep(wait);
      continue;
    }
    throw new Error('FOFA: ' + j.errmsg);
  }
  throw new Error('连续超频，停止（别硬刚，等几分钟）');
}

const all = [];
for (let p = 1; p <= pages; p++) {
  const j = await once(p);
  if (p === 1) console.error(`共 ${j.size} 条，取 ${pages} 页`);
  all.push(...(j.results || []));
  await sleep(1300);                               // 硬性间隔，宁慢勿封
}
console.log(JSON.stringify(all, null, 2));
```

## 结果直接进台账

```powershell
$env:FOFA_KEY = "..."
node fofa.mjs 'domain="example.com"' 3 > fofa.json

# 把每条 host 拆成 ip + service 落库，并连关系边
node -e "const d=require('./fofa.json');for(const [host,ip,port,proto,title]=[]) {}" # 用下面的脚本更省事
```

```js
// ingest-fofa.mjs —— 把 fofa.json 灌进 tai 台账
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
const rows = JSON.parse(fs.readFileSync('fofa.json', 'utf8'));
const tai = (args) => JSON.parse(execFileSync('node', ['E:/DSH/tai-kit/bin/tai.mjs', ...args, '--json'], { encoding: 'utf8' }));
const seen = new Map();
for (const r of rows) {
  const [host, ip, port, proto, title] = r;
  const ipRow = seen.get(ip) || tai(['asset', 'add', '--kind', 'ip', '--value', ip, '--source', 'fofa']);
  seen.set(ip, ipRow);
  const svc = tai(['asset', 'add', '--kind', 'service', '--value', ip, '--port', String(port || 0),
    '--proto', proto || '', '--title', title || '', '--source', 'fofa']);
  if (host && host !== ip) {
    const dom = tai(['asset', 'add', '--kind', 'domain', '--value', host.split('://').pop().split(':')[0], '--source', 'fofa']);
    tai(['link', dom.id, ipRow.id, 'resolves']);
  }
  tai(['link', ipRow.id, svc.id, 'hosts']);
}
console.log('done', rows.length);
```

## 收口检查

- `tai asset stats` —— 按 C 段看聚类，异常集中的段先扫
- `tai asset timeline` —— 确认都没重复灌
- 有 `cert` 字段的，用证书哈希把同一张证书的旁站连起来（这是 FOFA 最有价值的用法）
- 下一步：`tai skill read recon-pipeline` 把资产面转成端口面
