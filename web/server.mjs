// 本地 GUI + JSON API + 会话接线板。零依赖 http 服务。
// 认证：token（header x-tai-token / ?token= / cookie tai_token）。多操作员各自 token。
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { openDb, homeDir, now, id, getMeta } from '../lib/db.mjs';
import * as S from '../lib/store.mjs';
import * as R from '../lib/roles.mjs';
import * as P from '../lib/preflight.mjs';
import * as RP from '../lib/report.mjs';
import * as PT from '../lib/patch.mjs';
import * as JB from '../lib/jobs.mjs';

const HOME = process.env.TAI_HOME || undefined;
const PORT = Number(process.env.TAI_PORT || 8791);
const HOST = process.env.TAI_HOST || '127.0.0.1';
const db = openDb(HOME);

/* ---------- 操作员与 token ---------- */
function operatorsPath() { return path.join(homeDir(HOME), 'operators.json'); }

function loadOperators() {
  const p = operatorsPath();
  if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf8'));
  const admin = { token: crypto.randomBytes(16).toString('hex'), name: 'admin', role: 'admin', created_at: now() };
  fs.writeFileSync(p, JSON.stringify({ operators: [admin] }, null, 2) + '\n', 'utf8');
  return { operators: [admin] };
}

function saveOperators(o) { fs.writeFileSync(operatorsPath(), JSON.stringify(o, null, 2) + '\n', 'utf8'); }

function tokenOf(req, url) {
  const h = req.headers['x-tai-token'];
  if (typeof h === 'string' && h) return h;
  if (url && url.searchParams.get('token')) return url.searchParams.get('token');
  const c = req.headers.cookie || '';
  const m = c.match(/(?:^|;\s*)tai_token=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}

function auth(req, url) {
  const t = tokenOf(req, url);
  if (!t) return null;
  return loadOperators().operators.find((o) => o.token === t) || null;
}

/* ---------- helpers ---------- */
const json = (res, code, body) => {
  const buf = Buffer.from(JSON.stringify(body), 'utf8');
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': buf.length });
  res.end(buf);
};

const text = (res, code, body, type = 'text/plain; charset=utf-8') => {
  res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' });
  res.end(body);
};

const readJson = (req, limit = 4 * 1024 * 1024) => new Promise((resolve, reject) => {
  let n = 0; const chunks = [];
  req.on('data', (c) => { n += c.length; if (n > limit) { reject(new Error('body too large')); req.destroy(); return; } chunks.push(c); });
  req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(new Error('invalid JSON')); } });
  req.on('error', reject);
});

const onlyLocal = (req) => {
  const a = req.socket.remoteAddress || '';
  return a === '127.0.0.1' || a === '::1' || a === '::ffff:127.0.0.1';
};

/* ---------- beacon（会话接线板） ---------- */
function beaconCheckin(body) {
  const bid = String(body.id || '').trim();
  if (!bid) throw new Error('需要 id');
  const t = now();
  const ex = db.prepare(`SELECT * FROM beacon WHERE id=?`).get(bid);
  if (ex) db.prepare(`UPDATE beacon SET last_seen=?, host=?, label=COALESCE(NULLIF(?,''),label) WHERE id=?`)
    .run(t, body.host || ex.host, body.label || '', bid);
  else db.prepare(`INSERT INTO beacon (id,label,host,last_seen,created_at,note) VALUES (?,?,?,?,?,?)`)
    .run(bid, body.label || '', body.host || '', t, t, '');
  const tasks = db.prepare(`SELECT * FROM beacon_task WHERE beacon_id=? AND status='pending' ORDER BY rowid`).all(bid);
  for (const t2 of tasks) db.prepare(`UPDATE beacon_task SET status='delivered', delivered_at=? WHERE id=?`).run(t, t2.id);
  return { tasks: tasks.map((x) => ({ id: x.id, command: x.command })) };
}

function beaconResult(body) {
  const tid = String(body.task_id || '');
  const r = db.prepare(`UPDATE beacon_task SET status='done', output=?, exit_code=?, done_at=? WHERE id=?`)
    .run(String(body.output || ''), body.exit_code ?? null, now(), tid);
  return { updated: r.changes };
}

/* ---------- 路由 ---------- */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;

  try {
    // 只接受本机连接（想对外就用反代，别裸奔）
    if (!onlyLocal(req)) return json(res, 403, { ok: false, error: '只服务本机回环' });

    /* --- beacon 端点：用独立 token，不走 GUI 认证 --- */
    if (p.startsWith('/beacon/')) {
      const bt = loadOperators().beacon_token || loadOperators().operators[0].token;
      if (tokenOf(req, url) !== bt) return json(res, 403, { ok: false, error: 'beacon token 不对' });
      if (p === '/beacon/checkin' && req.method === 'POST') return json(res, 200, beaconCheckin(await readJson(req)));
      if (p === '/beacon/result' && req.method === 'POST') return json(res, 200, beaconResult(await readJson(req)));
      return json(res, 404, { ok: false });
    }

    /* --- 首页：无 token 就给登录页 --- */
    if (p === '/' || p === '/index.html') {
      const who = auth(req, url);
      if (!who) return text(res, 200, LOGIN_HTML, 'text/html; charset=utf-8');
      res.writeHead(200, { 'set-cookie': `tai_token=${encodeURIComponent(tokenOf(req, url))}; HttpOnly; SameSite=Strict; Path=/`, 'content-type': 'text/html; charset=utf-8' });
      return res.end(APP_HTML);
    }

    /* --- 认证墙 --- */
    const who = auth(req, url);
    if (!who) return json(res, 401, { ok: false, error: '需要 token（?token= 或 x-tai-token）' });

    const ENG = url.searchParams.get('eng') || getMeta(db, 'current_eng', 'default');
    const q = Object.fromEntries(url.searchParams.entries());

    if (p === '/api/whoami') return json(res, 200, { name: who.name, role: who.role });

    if (p === '/api/overview') {
      const stats = S.assetStats(db, ENG);
      const vulns = S.queryVulns(db, { engagement: ENG, limit: 5000 });
      const bySev = ['critical', 'high', 'medium', 'low', 'info'].map((s) => ({ sev: s, n: vulns.filter((v) => v.severity === s).length }));
      return json(res, 200, {
        engagement: ENG, stats, bySev,
        confirmed: vulns.filter((v) => v.status === 'confirmed').length,
        creds: S.listCredentials(db, { engagement: ENG }).length,
        evidence: S.listEvidence(db, { engagement: ENG }).length,
        chains: db.prepare(`SELECT COUNT(*) n FROM chain WHERE engagement_id=?`).get(stats.engagement).n,
        timeline: S.assetTimeline(db, { engagement: ENG }).summary,
        events: S.listEvents(db, { engagement: ENG, limit: 25 }),
      });
    }

    if (p === '/api/assets') return json(res, 200, S.queryAssets(db, { engagement: ENG, kind: q.kind, c_segment: q.seg, q: q.q, limit: q.limit || 300 }));
    if (p === '/api/asset' && req.method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, S.addAsset(db, { ...b, engagement: b.engagement || ENG }));
    }
    if (p === '/api/graph') return json(res, 200, S.assetGraph(db, { from: q.from || null, engagement: q.from ? null : ENG, depth: Number(q.depth || 3) }));
    if (p === '/api/timeline') return json(res, 200, S.assetTimeline(db, { engagement: ENG, day: q.day || null }));
    if (p === '/api/vulns') return json(res, 200, S.queryVulns(db, { engagement: ENG, severity: q.severity, status: q.status }));
    if (p === '/api/vuln' && req.method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, S.addVuln(db, { ...b, engagement: b.engagement || ENG }));
    }
    if (p === '/api/creds') return json(res, 200, S.listCredentials(db, { engagement: ENG }).map((c) => ({ ...c, secret: c.secret ? c.secret.slice(0, 2) + '***' : '' })));
    if (p === '/api/cred' && req.method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, S.addCredential(db, { ...b, engagement: b.engagement || ENG }));
    }
    if (p === '/api/shells') return json(res, 200, db.prepare(`SELECT * FROM webshell WHERE engagement_id=?`).all(S.ensureEngagement(db, ENG).id));
    if (p === '/api/tunnels') return json(res, 200, db.prepare(`SELECT * FROM tunnel WHERE engagement_id=?`).all(S.ensureEngagement(db, ENG).id));
    if (p === '/api/chains') return json(res, 200, db.prepare(`SELECT * FROM chain WHERE engagement_id=?`).all(S.ensureEngagement(db, ENG).id));
    if (p.startsWith('/api/chain/')) return json(res, 200, S.getChain(db, p.split('/').pop()));
    if (p === '/api/pocs') return json(res, 200, S.searchPoc(db, { engagement: ENG, q: q.q, category: q.category }));
    if (p === '/api/evidence') return json(res, 200, S.listEvidence(db, { engagement: ENG, kind: q.kind }));
    if (p.startsWith('/api/evidence/') && p.endsWith('/raw')) {
      const eid = p.split('/')[3];
      const row = db.prepare(`SELECT * FROM evidence WHERE id=?`).get(eid);
      if (!row || !row.ref || !fs.existsSync(row.ref)) return json(res, 404, { ok: false });
      const buf = fs.readFileSync(row.ref);
      res.writeHead(200, { 'content-type': row.mime || 'application/octet-stream', 'content-length': buf.length });
      return res.end(buf);
    }
    if (p === '/api/preflight') return json(res, 200, P.preflight());
    if (p === '/api/roles') return json(res, 200, R.listRoles(db));
    if (p === '/api/role' && req.method === 'GET') return json(res, 200, R.roleView(db, q.role || 'plan'));
    if (p === '/api/role' && req.method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, R.setRolePrompt(db, b.role, b.text, who.name));
    }
    if (p === '/api/role/reset' && req.method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, R.resetRolePrompt(db, b.role || 'all', who.name));
    }
    if (p === '/api/jobs') return json(res, 200, JB.list(db, { status: q.status, limit: 50 }));
    if (p === '/api/job' && req.method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, JB.enqueue(db, { name: b.name || b.spec, spec: b.spec, kind: b.kind || 'shell' }));
    }
    if (p === '/api/job/resume' && req.method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, JB.resume(db, b.id));
    }
    if (p === '/api/job/log') {
      const j = JB.list(db, { id: q.id })[0];
      if (!j) return json(res, 404, { ok: false });
      return json(res, 200, { job: j, log: JB.tailLog(j, HOME) });
    }
    if (p === '/api/beacons') return json(res, 200, db.prepare(`SELECT * FROM beacon ORDER BY last_seen DESC`).all());
    if (p === '/api/beacon/task' && req.method === 'POST') {
      const b = await readJson(req);
      const t = { id: id('bt'), beacon_id: b.beacon_id, command: b.command, created_at: now() };
      db.prepare(`INSERT INTO beacon_task (id,beacon_id,command,status,created_at) VALUES (?,?,?,?,?)`).run(t.id, t.beacon_id, t.command, 'pending', t.created_at);
      return json(res, 200, t);
    }
    if (p === '/api/beacon/tasks') return json(res, 200, db.prepare(`SELECT * FROM beacon_task WHERE beacon_id=? ORDER BY rowid DESC LIMIT 50`).all(q.beacon_id || ''));
    if (p === '/api/engagements') return json(res, 200, S.listEngagements(db));
    if (p === '/api/report') {
      const md = RP.buildReport(db, { engagement: ENG, includeSecrets: q.secrets === '1' });
      if (q.download === '1') {
        res.writeHead(200, { 'content-type': 'text/markdown; charset=utf-8', 'content-disposition': `attachment; filename="report-${ENG}.md"` });
        return res.end(md);
      }
      return json(res, 200, { markdown: md });
    }
    if (p === '/api/doctor') return json(res, 200, PT.doctor(q.resources || ''));

    return json(res, 404, { ok: false, error: 'no route ' + p });
  } catch (e) {
    return json(res, 400, { ok: false, error: String(e && e.message || e) });
  }
});

/* ---------- 页面 ---------- */
const LOGIN_HTML = `<!doctype html><meta charset="utf-8"><title>tai-kit</title>
<style>body{font:14px/1.6 system-ui;background:#0f1115;color:#e6e6e6;display:grid;place-items:center;height:100vh;margin:0}
form{background:#171a21;padding:24px 28px;border-radius:12px;border:1px solid #2a2f3a;min-width:320px}
input{width:100%;padding:8px;background:#0f1115;border:1px solid #2a2f3a;color:#e6e6e6;border-radius:6px;margin:8px 0}
button{padding:8px 16px;background:#3b82f6;color:#fff;border:0;border-radius:6px;cursor:pointer}
code{background:#0f1115;padding:2px 6px;border-radius:4px}</style>
<form onsubmit="location='/?token='+encodeURIComponent(document.getElementById('t').value);return false">
<h3>tai-kit</h3><p>粘贴 operator token（首次见 <code>operators.json</code>）</p>
<input id="t" placeholder="token" autofocus><button>进入</button></form>`;

const APP_HTML = `<!doctype html><html><head><meta charset="utf-8"><title>tai-kit · 作业台</title>
<style>
*{box-sizing:border-box}body{margin:0;font:13px/1.6 system-ui,sans-serif;background:#0f1115;color:#d7dae0}
#app{display:grid;grid-template-columns:170px 1fr;height:100vh}
nav{background:#12151b;border-right:1px solid #222732;padding:12px 0;overflow:auto}
nav b{display:block;padding:6px 14px;color:#7c8798;font-size:11px;letter-spacing:.08em;text-transform:uppercase}
nav a{display:block;padding:7px 14px;color:#c3c9d4;text-decoration:none;cursor:pointer;border-left:2px solid transparent}
nav a.on{background:#1a1f28;border-left-color:#3b82f6;color:#fff}
main{overflow:auto;padding:16px 20px}
h2{margin:0 0 12px;font-size:17px}
table{border-collapse:collapse;width:100%;margin:8px 0 18px}
th,td{border-bottom:1px solid #222732;padding:6px 8px;text-align:left;vertical-align:top}
th{color:#8b96a8;font-weight:500;font-size:12px}
tr:hover td{background:#141821}
.k{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;background:#1d2530;color:#9fb0c7}
.critical{background:#3a1414;color:#ff8080}.high{background:#3a2210;color:#ffb066}
.medium{background:#33330f;color:#e6e680}.low{background:#12281a;color:#7fd6a0}.info{background:#1d2530;color:#9fb0c7}
.card{background:#141821;border:1px solid #222732;border-radius:10px;padding:14px 16px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:10px}
.stat{background:#12151b;border:1px solid #222732;border-radius:10px;padding:12px}
.stat .n{font-size:24px;font-weight:600;color:#fff}.stat .l{color:#7c8798;font-size:12px}
input,textarea,select{background:#0f1115;border:1px solid #2a2f3a;color:#d7dae0;border-radius:6px;padding:6px 8px;font:inherit}
button{background:#26303d;color:#d7dae0;border:1px solid #2a303c;border-radius:6px;padding:6px 12px;cursor:pointer}
button.p{background:#1d4ed8;border-color:#1d4ed8;color:#fff}
pre{background:#0b0d11;border:1px solid #1d222b;border-radius:8px;padding:12px;overflow:auto;font-size:12px}
.evwall{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:10px}
.evwall .item{background:#12151b;border:1px solid #222732;border-radius:8px;padding:8px;font-size:11px;word-break:break-all}
.evwall img{width:100%;border-radius:6px;display:block;margin-bottom:6px}
.mono{font-family:ui-monospace,Consolas,monospace}
</style></head><body><div id="app">
<nav>
  <b>作业</b>
  <a data-t="overview" class="on">概览</a><a data-t="assets">资产</a><a data-t="graph">图谱</a><a data-t="timeline">时间线</a>
  <b>成果</b>
  <a data-t="vulns">漏洞</a><a data-t="creds">凭据</a><a data-t="shells">据点</a><a data-t="chains">攻击链</a>
  <a data-t="pocs">POC</a><a data-t="evidence">证据墙</a><a data-t="report">报告</a>
  <b>配置</b>
  <a data-t="roles">角色提示词</a><a data-t="preflight">技能体检</a><a data-t="jobs">长期作业</a><a data-t="beacons">接线板</a>
  <b>宿主</b>
  <a data-t="doctor">自愈状态</a>
</nav><main id="main"></main></div>
<script>
const T=new URLSearchParams(location.search).get('token')||'';
const api=(p,q)=>fetch('/api/'+p+(q?'?'+new URLSearchParams(q):''),{headers:{'x-tai-token':T}}).then(r=>r.json());
const post=(p,b)=>fetch('/api/'+p,{method:'POST',headers:{'x-tai-token':T,'content-type':'application/json'},body:JSON.stringify(b)}).then(r=>r.json());
const esc=s=>String(s??'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
const tbl=(hs,rows)=>'<table><tr>'+hs.map(h=>'<th>'+h+'</th>').join('')+'</tr>'+rows.map(r=>'<tr>'+r.map(c=>'<td>'+c+'</td>').join('')+'</tr>').join('')+'</table>';
const M=document.getElementById('main');
let cur='overview';
document.querySelectorAll('nav a').forEach(a=>a.onclick=()=>{document.querySelectorAll('nav a').forEach(x=>x.classList.remove('on'));a.classList.add('on');cur=a.dataset.t;render();});
const R={};
R.overview=async()=>{const o=await api('overview');
 return '<h2>概览 · '+esc(o.engagement)+'</h2><div class="grid">'+
 [['资产',o.stats.total],['已确认漏洞',o.confirmed],['凭据',o.creds],['证据',o.evidence],['攻击链',o.chains]]
 .map(([l,n])=>'<div class="stat"><div class="n">'+n+'</div><div class="l">'+l+'</div></div>').join('')+'</div>'+
 '<div class="card"><h2>漏洞分级</h2>'+tbl(['严重级','数量'],o.bySev.map(x=>['<span class="k '+x.sev+'">'+x.sev+'</span>',x.n]))+'</div>'+
 '<div class="card"><h2>哪天收了多少</h2>'+tbl(['日期','数量','类型'],o.timeline.map(d=>[d.day,d.count,d.kinds.join(',')]))+'</div>'+
 '<div class="card"><h2>最近动作</h2>'+tbl(['时间','动作','对象','备注'],o.events.map(e=>[e.at.slice(0,19),e.kind,e.subject,esc(e.payload)]))+'</div>';};
R.assets=async()=>{const rows=await api('assets');
 return '<h2>资产 ('+rows.length+')</h2>'+tbl(['ID','类型','值','C 段','发现'],rows.map(r=>['<span class="mono">'+r.id+'</span>',r.kind,esc(r.value)+(r.port?':'+r.port:''),r.c_segment,String(r.discovered_at).slice(0,10)]));};
R.graph=async()=>{const g=await api('graph');
 const lab=id=>{const n=g.nodes.find(x=>x.id===id);return n?esc(n.kind+':'+n.value):id;};
 return '<h2>资产图谱</h2><p>节点 '+g.nodes.length+' / 边 '+g.edges.length+'</p>'+
 tbl(['起点','关系','终点'],g.edges.map(e=>[lab(e.from_id),'<span class="k">'+e.relation+'</span>',lab(e.to_id)]));};
R.timeline=async()=>{const t=await api('timeline');
 return '<h2>时间线</h2>'+tbl(['日期','数量','类型'],t.summary.map(d=>[d.day,d.count,d.kinds.join(',')]));};
R.vulns=async()=>{const rows=await api('vulns');
 return '<h2>漏洞 ('+rows.length+')</h2>'+tbl(['ID','严重级','状态','标题','CVE','证据'],rows.map(r=>['<span class="mono">'+r.id+'</span>','<span class="k '+r.severity+'">'+r.severity+'</span>',r.status,esc(r.title),r.cve||'-',esc((r.evidence||'').slice(0,60))]));};
R.creds=async()=>{const rows=await api('creds');
 return '<h2>凭据 ('+rows.length+')</h2>'+tbl(['ID','类型','用户名','口令','来源','自建'],rows.map(r=>['<span class="mono">'+r.id+'</span>',r.kind,r.username,r.secret,r.source||'-',r.self_created?'是':'']));};
R.shells=async()=>{const s=await api('shells'),t=await api('tunnels');
 return '<h2>WebShell</h2>'+tbl(['类型','状态','URL'],s.map(x=>[x.kind,x.status,esc(x.url)]))+
 '<h2>隧道</h2>'+tbl(['类型','端口','端点','状态'],t.map(x=>[x.kind,x.listen_port??'-',esc(x.endpoint),x.status]));};
R.chains=async()=>{const cs=await api('chains');
 let h='<h2>攻击链 ('+cs.length+')</h2>';
 for(const c of cs){const f=await api('chain/'+c.id);
  h+='<div class="card"><h2>'+esc(c.name)+' '+(f.complete?'<span class="k low">完整</span>':'<span class="k high">有步骤缺命令</span>')+'</h2>'+
   tbl(['#','阶段','动作','命令','结果','证据'],f.steps.map(s=>[s.seq,s.stage,esc(s.action),
    s.has_command?'<span class="mono">'+esc(String(s.command).slice(0,80))+'</span>':'<b>缺</b>',s.ok?'成功':'失败',s.evidence.length]))+'</div>';}
 return h||'<h2>攻击链</h2><p>还没有。</p>';};
R.pocs=async()=>{const rows=await api('pocs');
 return '<h2>POC ('+rows.length+')</h2>'+tbl(['归类','名称','CVE','验证'],rows.map(r=>[r.category,esc(r.name),r.cve||'-',r.verified?'是':'']));};
R.evidence=async()=>{const rows=await api('evidence');
 return '<h2>证据墙 ('+rows.length+')</h2><div class="evwall">'+rows.map(e=>
  '<div class="item">'+(e.mime&&e.mime.startsWith('image/')?'<img src="/api/evidence/'+e.id+'/raw?token='+encodeURIComponent(T)+'">':'')+
  '<div><span class="k">'+e.kind+'</span></div><div>'+esc(e.note||e.ref)+'</div><div class="mono">'+e.sha256.slice(0,16)+'…</div><div>'+e.bytes+'B</div></div>').join('')+'</div>';};
R.report=async()=>{const r=await api('report');
 return '<h2>报告</h2><p><button class="p" onclick="location=\\'/api/report?download=1&token='+encodeURIComponent(T)+'\\'">下载 .md</button></p><pre>'+esc(r.markdown)+'</pre>';};
R.roles=async()=>{const rs=await api('roles');
 let h='<h2>角色提示词</h2><p>切角色 = 换工作视角。改过的存 DB，reset 回内置。</p>'+tbl(['角色','标题','状态','长度',''],
  rs.map(r=>[r.role,r.title,r.custom?'<span class="k high">自定义</span>':'内置',r.length,
   '<button onclick="viewRole(\\''+r.role+'\\')">看</button> <button onclick="resetRole(\\''+r.role+'\\')">回滚</button>']));
 return h+'<pre id="rolebox">点「看」显示提示词</pre>';};
R.preflight=async()=>{const p=await api('preflight');
 return '<h2>技能体检</h2><p>就绪 '+p.okCount+'，缺口 '+p.missCount+'</p>'+
 p.groups.map(g=>'<div class="card"><h2>'+g.group+' '+g.ready+'/'+g.total+'</h2>'+tbl(['','项','说明','详情'],
  g.rows.map(r=>[(r.status==='ok'?'✓':r.status==='missing'?'✗':'i'),r.id,esc(r.note),esc(r.detail)]))+'</div>').join('');};
R.jobs=async()=>{const rows=await api('jobs');
 return '<h2>长期作业</h2><p>状态进 DB，重启后再起 worker 即可续跑。</p>'+
 tbl(['ID','状态','尝试','名称'],rows.map(r=>['<span class="mono">'+r.id+'</span>',r.status,r.attempts+'x',esc(r.name)]));};
R.beacons=async()=>{const rows=await api('beacons');
 return '<h2>会话接线板</h2><p>被控端 POST /beacon/checkin 取任务，POST /beacon/result 回结果。</p>'+
 tbl(['ID','标签','主机','上次'],rows.map(r=>[r.id,r.label,r.host,r.last_seen]));};
R.doctor=async()=>{const d=await api('doctor',{resources:''});
 return '<h2>宿主自愈状态</h2><pre>'+esc(JSON.stringify(d,null,2))+'</pre><p>用 <span class="mono">tai patch doctor --resources "&lt;安装目录&gt;/resources"</span> 指定真实路径。</p>';};
async function viewRole(role){const v=await api('role',{role});document.getElementById('rolebox').textContent='['+v.role+' / '+v.title+']\\n'+v.prompt;}
async function resetRole(role){await post('role/reset',{role});render();}
async function render(){try{M.innerHTML='<p>加载中…</p>';M.innerHTML=await R[cur]();}catch(e){M.innerHTML='<pre>'+esc(e.message)+'</pre>';}}
render();
</script></body></html>`;

server.listen(PORT, HOST, () => {
  const ops = loadOperators();
  const admin = ops.operators.find((o) => o.role === 'admin') || ops.operators[0];
  console.log(`tai-kit web  http://${HOST}:${PORT}/?token=${admin.token}`);
  console.log(`数据目录 ${homeDir(HOME)}`);
  console.log(`操作员 ${ops.operators.map((o) => o.name + '(' + o.role + ')').join(', ')}`);
  if (process.argv.includes('--worker')) {
    console.log('已内置 worker：会持续领取作业');
    JB.runWorker(db, { home: HOME }).catch((e) => console.error('worker:', e.message));
  }
});
