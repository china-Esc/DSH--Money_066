---
name: cn-proxy-pool
category: 内网穿透与横向
requires: [node]
summary: 国内免费 HTTP/SOCKS5 代理池：抓取→验活→打分→按需轮换；只用命令级代理参数，绝不改本机网络配置
---

# cn-proxy-pool —— 代理池

## 铁律（先看这条）

**只用命令级代理参数**：`curl -x`、`proxychains4`、`ffuf -x`、`nuclei -proxy`。
**绝不**改 Windows 的 `WinINET` / 系统代理 / hosts / 路由表。
理由：改系统配置会影响你所有其他流量（包括你正在用的会话），而且忘了恢复就是事故。

## 什么时候用

- 目标有 WAF 或按 IP 限速，需要换源
- 需要高频请求（目录爆破、参数 fuzz、口令喷洒）但不想封掉自己出口 IP
- 免费代理的代价是**不稳定 + 随时失效 + 可能带毒**，所以只做"低价值高频"的活；
  要凭据、要写数据的请求**不要走免费代理**

## 抓取 → 验活 → 打分

```js
// pool.mjs —— node pool.mjs refresh|pick|list
import fs from 'node:fs';
const FILE = 'proxies.json';
const SOURCES = [
  'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt',
  'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt',
  'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt',
  'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt',
];
const TIMEOUT = 6000;
const CONCURRENCY = 40;

async function grab() {
  const set = new Set();
  for (const u of SOURCES) {
    try {
      const t = await (await fetch(u)).text();
      for (const line of t.split('\n')) {
        const v = line.trim();
        if (/^\d{1,3}(\.\d{1,3}){3}:\d{2,5}$/.test(v)) set.add(v);
      }
    } catch (e) { console.error('抓取失败', u, e.message); }
  }
  return [...set];
}

async function alive(addr) {
  const kind = addr.includes('socks') ? 'socks5' : 'http';
  const url = `http://www.baidu.com/`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT);
  const t0 = Date.now();
  try {
    // Node 原生 fetch 不支持代理，这里用 undici ProxyAgent 或直接调 curl
    const { execFileSync } = await import('node:child_process');
    const out = execFileSync('curl', ['-s', '-o', '/dev/null', '-w', '%{http_code}',
      '-x', `${kind === 'socks5' ? 'socks5h' : 'http'}://${addr}`, url, '-m', '6'], { encoding: 'utf8', timeout: 8000 });
    const ok = out.trim() === '200' || out.trim() === '204';
    return { addr, ok, ms: Date.now() - t0 };
  } catch { return { addr, ok: false, ms: -1 }; } finally { clearTimeout(timer); }
}

async function pool(arr, n) {
  const out = []; let i = 0;
  await Promise.all(Array.from({ length: n }, async () => {
    while (i < arr.length) out.push(await alive(arr[i++]));
  }));
  return out;
}

const cmd = process.argv[2] || 'list';
if (cmd === 'refresh') {
  const cand = await grab();
  console.error(`候选 ${cand.length}，开始验活（并发 ${CONCURRENCY}）…`);
  const res = (await pool(cand, CONCURRENCY)).filter(r => r.ok);
  res.sort((a, b) => a.ms - b.ms);
  fs.writeFileSync(FILE, JSON.stringify(res, null, 2));
  console.log(`可用 ${res.length} / ${cand.length}，最快 ${res[0]?.ms ?? '-'}ms`);
} else if (cmd === 'pick') {
  const res = JSON.parse(fs.readFileSync(FILE, 'utf8'));
  // 只从「快且稳」的前 30% 里随机挑，避免拿到刚好还没死的慢代理
  const good = res.slice(0, Math.max(1, Math.floor(res.length * 0.3)));
  const p = good[Math.floor(Math.random() * good.length)];
  console.log(p ? `${p.addr} (${p.ms}ms)` : '');
} else {
  console.log(fs.existsSync(FILE) ? fs.readFileSync(FILE, 'utf8') : '[]');
}
```

```bash
node pool.mjs refresh      # 抓 + 验活 + 存
node pool.mjs pick         # 取一个最优的
```

## 接进具体工具

```bash
P=$(node pool.mjs pick)

# ffuf
ffuf -u "http://target/FUZZ" -w dict.txt -x "http://$P" -mc 200,301,302,403 -t 20

# nuclei
nuclei -l urls.txt -proxy "http://$P" -rl 50

# curl
curl -x "http://$P" -s -o /dev/null -w '%{http_code}\n' http://target/

# proxychains（批量、多协议时最省事）
echo "socks5 $P" >> /etc/proxychains4.conf   # ← 这是改配置，仅限你自己的测试机
proxychains4 -q ffuf ...
```

## 轮换策略

| 场景 | 做法 |
| --- | --- |
| 目录爆破 | 每 200 请求换一次；遇到 403/429 立刻换 |
| 参数 fuzz | 每 50 请求换一次（更敏感） |
| 口令喷洒 | **不要用免费代理**，出口 IP 变化会触发目标的风控告警 |
| 爬取 | 每页换；失败重试时必换，不换等于告诉对方你是谁 |

## 风险

- 免费代理**能看到你的明文 HTTP**，任何带凭据/Cookie 的请求都会泄露给代理所有者
- 有些免费代理会注入广告/恶意响应 —— 拿到异常 HTML 先怀疑代理
- 建议：只对 `http://` 低价值目标用；`https://` 走 `CONNECT` 虽然不可见内容，但代理仍知道你在访问谁
