---
name: browser-automation
category: Web攻击
requires: [node]
summary: 复用真实浏览器登录态驱动后台：CDP 接管已登录 Chrome、直接读 cookie/IndexedDB、headless 兜底与反检测要点
---

# browser-automation —— 复用真实浏览器

## 为什么不用纯 requests

现代后台大量是 SPA：登录态在 `IndexedDB` / `localStorage` / 内存 JWT 里，还带设备指纹校验。
纯 requests 复现登录态的成本远高于**直接接管一个已经登录的浏览器**。

## 方式一：接管已登录的 Chrome（最有效）

```powershell
# 1) 用独立 profile 启动，开调试端口（别用你日常 profile，避免污染）
& "C:\Program Files\Google\Chrome\Application\chrome.exe" `
  --remote-debugging-port=9222 `
  --user-data-dir="$env:TEMP\chrome-pentest" `
  --no-first-run

# 2) 人工在里面登录目标后台（这一步必须人工，包括过验证码/短信）
# 3) 枚举页面 target
curl -s http://127.0.0.1:9222/json/list | ConvertFrom-Json | Select-Object id,url,title
```

然后两种用法：

**A. 直接读登录态（最快，适合转成脚本）**

```js
// dump-state.mjs —— 把 cookie 与 storage 全倒出来
const list = await (await fetch('http://127.0.0.1:9222/json/list')).json();
const page = list.find(t => t.type === 'page' && t.url.includes('target-host'));
const ws = new WebSocket(page.webSocketDebuggerUrl);
let id = 0; const pend = new Map();
ws.addEventListener('message', (e) => { const m = JSON.parse(e.data); if (pend.has(m.id)) { pend.get(m.id)(m.result); pend.delete(m.id); } });
const send = (method, params = {}) => new Promise(r => { const i = ++id; pend.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });

await new Promise(r => ws.addEventListener('open', r));
const cookies = await send('Network.getAllCookies');
const ls = await send('Runtime.evaluate', { expression: 'JSON.stringify(Object.entries(localStorage))', returnByValue: true });
const ss = await send('Runtime.evaluate', { expression: 'JSON.stringify(Object.entries(sessionStorage))', returnByValue: true });
console.log(JSON.stringify({ cookies: cookies.cookies, localStorage: JSON.parse(ls.result.value), sessionStorage: JSON.parse(ss.result.value) }, null, 2));
```

拿到 cookie 后转给 curl / ffuf / nuclei：

```bash
curl -H "Cookie: $(node -e "..." )" http://target/api/user/info
```

**B. 直接在页面上下文里发请求（绕 CORS 和自定义签名）**

```js
// 关键：在页面里执行，签名函数、加密库、设备指纹全都是现成的
const r = await send('Runtime.evaluate', {
  expression: `fetch('/api/admin/users?page=1', {credentials:'include'}).then(r=>r.text())`,
  awaitPromise: true, returnByValue: true,
});
console.log(r.result.value);
```
**这是对付前端签名（`sign`/`X-Timestamp`/WASM 加密）最省力的办法** —— 不用逆，直接借它的手。

## 方式二：Playwright（要自动化多页/多账号）

```js
import { chromium } from 'playwright';
const ctx = await chromium.launchPersistentContext(process.env.TEMP + '/pw-profile', {
  headless: false,
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto('http://target/login');
await page.fill('#user', 'admin'); await page.fill('#pass', '***');
await page.click('button[type=submit]');
await page.waitForURL('**/dashboard');
// 之后 page.request 会带着同一份 cookie
const api = await page.request.get('http://target/api/user/info');
```

## 反检测要点（headless 被识别时）

| 特征 | 处理 |
| --- | --- |
| `navigator.webdriver` | `--disable-blink-features=AutomationControlled` + `Object.defineProperty` 覆盖 |
| Headless UA | 显式设 `userAgent` 为真实 Chrome UA |
| 缺插件/字体 | 用 `launchPersistentContext` 真实 profile，别用裸 headless |
| Canvas/WebGL 指纹 | 真实浏览器天然通过，这是"接管"相对"模拟"的核心优势 |
| 鼠标轨迹 | 用 `page.mouse.move` 分步移动，别直接 `click` 坐标 |

## 落库

```powershell
node E:\DSH\tai-kit\bin\tai.mjs evidence add-file .\admin-users.png --kind screenshot --note "后台用户列表（复用登录态）"
node E:\DSH\tai-kit\bin\tai.mjs cred add --kind cookie --username "admin-session" --secret "<cookie 摘要>" --source "复用已登录浏览器"
```

## 边界

- 只接管**你自己有权限控制**的浏览器实例；不要动用户日常 profile
- 从 profile 里读到的 cookie 等同于凭据 —— 按凭据管理：报告里默认脱敏，别贴原文
- 调试端口 `9222` 是**无认证的本机接口**，用完关掉进程，别留在后台
