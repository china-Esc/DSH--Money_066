// 领域操作：资产 / 漏洞 / 凭据 / WebShell / 隧道 / 攻击链 / POC / 证据 / 角色 / 接线板
import { id, now, sha256, cSegmentOf, logEvent, homeDir } from './db.mjs';
import { normalizeAssetValue, checkTarget } from './scope.mjs';
import * as CR from './crypto.mjs';
import fs from 'node:fs';
import path from 'node:path';

/** 范围守卫统一入口：block 抛错，warn 记事件后放行 */
function gate(db, raw, { kind = 'host', engagement = null, where = '' } = {}) {
  const r = checkTarget(db, raw, { kind });
  if (r.action === 'block') throw new Error('范围守卫拒绝：' + raw + ' — ' + r.reason);
  if (r.action === 'warn') {
    logEvent(db, { engagementId: engagement, kind: 'scope.warn', subject: where || raw, payload: r.reason });
  }
  return r;
}

const J = (v) => (typeof v === 'string' ? v : JSON.stringify(v ?? null));

/* ---------------- engagement ---------------- */
export function ensureEngagement(db, name = 'default', operator = '') {
  const found = db.prepare(`SELECT * FROM engagement WHERE name = ?`).get(name);
  if (found) return found;
  const row = { id: id('eng'), name, created_at: now(), operator, scope_note: '' };
  db.prepare(`INSERT INTO engagement (id, name, scope_note, operator, created_at) VALUES (?,?,?,?,?)`)
    .run(row.id, name, '', operator, row.created_at);
  return row;
}

export function listEngagements(db) {
  return db.prepare(`SELECT * FROM engagement ORDER BY created_at`).all();
}

/* ---------------- asset ---------------- */
export function addAsset(db, a) {
  const eng = a.engagement_id || ensureEngagement(db, a.engagement || 'default').id;
  const ts = now();
  const port = a.port == null ? null : Number(a.port);
  const value = normalizeAssetValue(a.kind, a.value);
  if (!value) throw new Error('资产值为空');
  gate(db, value, { kind: a.kind === 'ip' ? 'ip' : 'host', engagement: eng, where: 'asset:' + a.kind });
  a = { ...a, value };
  const existing = db.prepare(
    `SELECT * FROM asset WHERE engagement_id=? AND kind=? AND value=? AND (port IS ?)`
  ).get(eng, a.kind, a.value, port);
  if (existing) {
    db.prepare(`UPDATE asset SET last_seen_at=?, banner=COALESCE(NULLIF(?,''),banner),
      product=COALESCE(NULLIF(?,''),product), version=COALESCE(NULLIF(?,''),version),
      title=COALESCE(NULLIF(?,''),title), notes=COALESCE(NULLIF(?,''),notes) WHERE id=?`)
      .run(ts, a.banner || '', a.product || '', a.version || '', a.title || '', a.notes || '', existing.id);
    return { ...db.prepare(`SELECT * FROM asset WHERE id=?`).get(existing.id), _updated: true };
  }
  const row = {
    id: id('a'), engagement_id: eng, kind: a.kind, value: a.value,
    title: a.title || '', c_segment: a.c_segment || cSegmentOf(a.value),
    port, proto: a.proto || '', banner: a.banner || '', product: a.product || '',
    version: a.version || '', source: a.source || '', discovered_at: a.discovered_at || ts,
    last_seen_at: ts, notes: a.notes || '',
  };
  db.prepare(`INSERT INTO asset (id,engagement_id,kind,value,title,c_segment,port,proto,banner,product,version,source,discovered_at,last_seen_at,notes)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.kind, row.value, row.title, row.c_segment, row.port,
      row.proto, row.banner, row.product, row.version, row.source, row.discovered_at, row.last_seen_at, row.notes);
  logEvent(db, { engagementId: eng, kind: 'asset.add', subject: row.id, payload: `${row.kind}:${row.value}` });
  return row;
}

export function linkAssets(db, fromId, toId, relation, note = '') {
  const row = { id: id('lnk'), from_id: fromId, to_id: toId, relation, note, created_at: now() };
  db.prepare(`INSERT OR IGNORE INTO asset_link (id,from_id,to_id,relation,note,created_at) VALUES (?,?,?,?,?,?)`)
    .run(row.id, row.from_id, row.to_id, row.relation, row.note, row.created_at);
  return db.prepare(`SELECT * FROM asset_link WHERE from_id=? AND to_id=? AND relation=?`)
    .get(fromId, toId, relation);
}

export function queryAssets(db, { engagement, kind, c_segment, q, limit = 200 } = {}) {
  const eng = engagement ? ensureEngagement(db, engagement).id : null;
  const w = [], p = [];
  if (eng) { w.push('engagement_id=?'); p.push(eng); }
  if (kind) { w.push('kind=?'); p.push(kind); }
  if (c_segment) { w.push('c_segment=?'); p.push(c_segment); }
  if (q) { w.push('(value LIKE ? OR title LIKE ? OR banner LIKE ? OR product LIKE ?)'); p.push(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`); }
  const sql = `SELECT * FROM asset ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY discovered_at DESC LIMIT ?`;
  return db.prepare(sql).all(...p, Number(limit));
}

export function assetStats(db, engagement) {
  const eng = ensureEngagement(db, engagement).id;
  const byKind = db.prepare(`SELECT kind, COUNT(*) n FROM asset WHERE engagement_id=? GROUP BY kind ORDER BY n DESC`).all(eng);
  const bySeg = db.prepare(`SELECT c_segment, COUNT(*) n FROM asset WHERE engagement_id=? AND c_segment<>'' GROUP BY c_segment ORDER BY n DESC`).all(eng);
  const total = db.prepare(`SELECT COUNT(*) n FROM asset WHERE engagement_id=?`).get(eng).n;
  return { engagement: eng, total, byKind, bySegment: bySeg };
}

/** 资产图谱：从某资产出发 BFS，返回节点与边 */
export function assetGraph(db, { from = null, engagement, depth = 3 } = {}) {
  const links = db.prepare(`SELECT * FROM asset_link`).all();
  const byId = new Map(db.prepare(`SELECT * FROM asset`).all().map((r) => [r.id, r]));
  const starts = from ? [from] : (engagement
    ? db.prepare(`SELECT id FROM asset WHERE engagement_id=?`).all(ensureEngagement(db, engagement).id).map((r) => r.id)
    : [...byId.keys()]);
  const seen = new Set(starts), nodes = [], edges = [];
  let frontier = starts;
  for (let d = 0; d < depth && frontier.length; d++) {
    const next = [];
    for (const cur of frontier) {
      for (const l of links) {
        if (l.from_id !== cur && l.to_id !== cur) continue;
        if (!edges.find((e) => e.id === l.id)) edges.push(l);
        const other = l.from_id === cur ? l.to_id : l.from_id;
        if (!seen.has(other)) { seen.add(other); next.push(other); }
      }
    }
    frontier = next;
  }
  for (const sid of seen) if (byId.has(sid)) nodes.push(byId.get(sid));
  return { nodes, edges };
}

/** 时间线：哪天收了多少，可下钻到条目 */
export function assetTimeline(db, { engagement, day = null } = {}) {
  const eng = ensureEngagement(db, engagement).id;
  const rows = db.prepare(`SELECT id, kind, value, discovered_at FROM asset WHERE engagement_id=?`).all(eng);
  const days = new Map();
  for (const r of rows) {
    const d = String(r.discovered_at).slice(0, 10);
    if (!days.has(d)) days.set(d, []);
    days.get(d).push(r);
  }
  const summary = [...days.entries()]
    .map(([d, list]) => ({ day: d, count: list.length, kinds: [...new Set(list.map((x) => x.kind))] }))
    .sort((a, b) => b.day.localeCompare(a.day));
  if (day) return { day, items: days.get(day) || [] };
  return { summary };
}

/* ---------------- vuln ---------------- */
export function addVuln(db, v) {
  const eng = v.engagement_id || ensureEngagement(db, v.engagement || 'default').id;

  if (v.target) gate(db, v.target, { engagement: eng, where: 'vuln.target' });
  const row = {
    id: id('v'), engagement_id: eng, asset_id: v.asset_id || null,
    title: v.title, severity: v.severity || 'info', status: v.status || 'candidate',
    cve: v.cve || '', target: v.target || '', evidence: v.evidence || '',
    verified_at: v.status === 'confirmed' ? now() : null, created_at: now(),
  };
  if (v.cve && v.asset_id) {
    const dup = db.prepare(`SELECT * FROM vuln WHERE engagement_id=? AND asset_id=? AND cve=? AND target=?`)
      .get(eng, v.asset_id, v.cve, row.target);
    if (dup) {
      db.prepare(`UPDATE vuln SET status=?, evidence=?, severity=?, verified_at=? WHERE id=?`)
        .run(row.status, row.evidence || dup.evidence, row.severity, row.status === 'confirmed' ? now() : dup.verified_at, dup.id);
      return db.prepare(`SELECT * FROM vuln WHERE id=?`).get(dup.id);
    }
  }
  db.prepare(`INSERT INTO vuln (id,engagement_id,asset_id,title,severity,status,cve,target,evidence,verified_at,created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.asset_id, row.title, row.severity, row.status, row.cve, row.target, row.evidence, row.verified_at, row.created_at);
  logEvent(db, { engagementId: eng, kind: 'vuln.add', subject: row.id, payload: `${row.severity}:${row.title}` });
  return row;
}

export function queryVulns(db, { engagement, severity, status, limit = 200 } = {}) {
  const eng = engagement ? ensureEngagement(db, engagement).id : null;
  const w = [], p = [];
  if (eng) { w.push('engagement_id=?'); p.push(eng); }
  if (severity) { w.push('severity=?'); p.push(severity); }
  if (status) { w.push('status=?'); p.push(status); }
  return db.prepare(`SELECT * FROM vuln ${w.length ? 'WHERE ' + w.join(' AND ') : ''}
    ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, created_at DESC LIMIT ?`)
    .all(...p, Number(limit));
}

/* ---------------- credential ---------------- */
export function addCredential(db, c) {
  const eng = c.engagement_id || ensureEngagement(db, c.engagement || 'default').id;
  const row = {
    id: id('c'), engagement_id: eng, asset_id: c.asset_id || null,
    kind: c.kind || 'password', username: c.username || '',
    secret: CR.seal(db, c.secret || ''),
    source: c.source || '', self_created: c.self_created ? 1 : 0, note: c.note || '', created_at: now(),
  };
  db.prepare(`INSERT INTO credential (id,engagement_id,asset_id,kind,username,secret,source,self_created,note,created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.asset_id, row.kind, row.username, row.secret, row.source, row.self_created, row.note, row.created_at);
  logEvent(db, { engagementId: eng, kind: 'cred.add', subject: row.id, payload: `${row.kind}:${row.username}` });
  return { ...row, secret: CR.mask(CR.open(db, row.secret)) };
}

/** 显式取明文（唯一入口，写审计事件） */
export function revealCredential(db, credId) {
  const r = db.prepare(`SELECT * FROM credential WHERE id=?`).get(credId);
  if (!r) throw new Error('没有这个凭据: ' + credId);
  logEvent(db, { engagementId: r.engagement_id, kind: 'cred.reveal', subject: credId, payload: '' });
  return { ...r, secret: CR.open(db, r.secret) };
}


export function listCredentials(db, { engagement, limit = 200, reveal = false } = {}) {
  const eng = engagement ? ensureEngagement(db, engagement).id : null;
  const rows = db.prepare(`SELECT * FROM credential ${eng ? 'WHERE engagement_id=?' : ''} ORDER BY created_at DESC LIMIT ?`)
    .all(...(eng ? [eng] : []), Number(limit));
  return rows.map((r) => ({
    ...r,
    sealed: CR.isSealed(db.prepare(`SELECT secret FROM credential WHERE id=?`).get(r.id).secret),
    secret: reveal ? CR.open(db, r.secret) : CR.mask(CR.open(db, r.secret)),
  }));
}

/* ---------------- webshell / tunnel ---------------- */
export function addWebshell(db, w) {
  const eng = w.engagement_id || ensureEngagement(db, w.engagement || 'default').id;
  const row = {
    id: id('ws'), engagement_id: eng, asset_id: w.asset_id || null, url: w.url,
    kind: w.kind || 'other', status: w.status || 'live', note: w.note || '', created_at: now(),
  };
  db.prepare(`INSERT INTO webshell (id,engagement_id,asset_id,url,kind,status,note,created_at) VALUES (?,?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.asset_id, row.url, row.kind, row.status, row.note, row.created_at);
  return row;
}

export function addTunnel(db, t) {
  const eng = t.engagement_id || ensureEngagement(db, t.engagement || 'default').id;
  const row = {
    id: id('tn'), engagement_id: eng, entry_asset_id: t.entry_asset_id || null,
    kind: t.kind || 'other', listen_port: t.listen_port == null ? null : Number(t.listen_port),
    endpoint: t.endpoint || '', status: t.status || 'up', note: t.note || '', created_at: now(),
  };
  db.prepare(`INSERT INTO tunnel (id,engagement_id,entry_asset_id,kind,listen_port,endpoint,status,note,created_at) VALUES (?,?,?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.entry_asset_id, row.kind, row.listen_port, row.endpoint, row.status, row.note, row.created_at);
  return row;
}

/* ---------------- chain (接线板) ---------------- */
export function addChain(db, c) {
  const eng = c.engagement_id || ensureEngagement(db, c.engagement || 'default').id;
  const row = { id: id('ch'), engagement_id: eng, name: c.name, note: c.note || '', created_at: now() };
  db.prepare(`INSERT INTO chain (id,engagement_id,name,note,created_at) VALUES (?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.name, row.note, row.created_at);
  return row;
}

export const CHAIN_STAGES = ['recon', 'internet', 'boundary', 'internal', 'target'];

export function addChainStep(db, s) {
  const seq = s.seq != null ? Number(s.seq)
    : (db.prepare(`SELECT COALESCE(MAX(seq),0) m FROM chain_step WHERE chain_id=?`).get(s.chain_id).m + 1);
  const row = {
    id: id('st'), chain_id: s.chain_id, seq,
    stage: s.stage || 'recon', action: s.action, command: s.command || '',
    asset_id: s.asset_id || null, vuln_id: s.vuln_id || null,
    credential_id: s.credential_id || null, tunnel_id: s.tunnel_id || null,
    ok: s.ok === false ? 0 : 1, note: s.note || '', at: now(),
  };
  db.prepare(`INSERT INTO chain_step (id,chain_id,seq,stage,action,command,asset_id,vuln_id,credential_id,tunnel_id,ok,note,at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(row.id, row.chain_id, row.seq, row.stage, row.action, row.command,
      row.asset_id, row.vuln_id, row.credential_id, row.tunnel_id, row.ok, row.note, row.at);
  logEvent(db, { engagementId: null, kind: 'chain.step', subject: row.id, payload: `${row.stage}:${row.action}` });
  return row;
}

export function getChain(db, chainId) {
  const chain = db.prepare(`SELECT * FROM chain WHERE id=?`).get(chainId);
  if (!chain) return null;
  const steps = db.prepare(`SELECT * FROM chain_step WHERE chain_id=? ORDER BY seq`).all(chainId);
  // 完整度：有没有实际命令、有没有关联证据
  const verified = steps.map((s) => ({
    ...s,
    has_command: Boolean(String(s.command || '').trim()),
    evidence: db.prepare(`SELECT id, kind, sha256 FROM evidence WHERE chain_step_id=?`).all(s.id),
  }));
  const complete = steps.length > 0 && steps.every((s) => String(s.command || '').trim());
  return { ...chain, steps: verified, complete, stages: [...new Set(steps.map((s) => s.stage))] };
}

/* ---------------- poc ---------------- */
export function addPoc(db, p) {
  const eng = p.engagement_id || ensureEngagement(db, p.engagement || 'default').id;
  const row = {
    id: id('poc'), engagement_id: eng, category: p.category || 'other', name: p.name,
    cve: p.cve || '', path: p.path || '', content: p.content || '',
    verified: p.verified ? 1 : 0, created_at: now(),
  };
  db.prepare(`INSERT INTO poc (id,engagement_id,category,name,cve,path,content,verified,created_at) VALUES (?,?,?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.category, row.name, row.cve, row.path, row.content, row.verified, row.created_at);
  return row;
}

export function searchPoc(db, { q, category, engagement, limit = 100 } = {}) {
  const w = [], p = [];
  if (engagement) { w.push('engagement_id=?'); p.push(ensureEngagement(db, engagement).id); }
  if (category) { w.push('category=?'); p.push(category); }
  if (q) { w.push('(name LIKE ? OR cve LIKE ? OR content LIKE ?)'); p.push(`%${q}%`, `%${q}%`, `%${q}%`); }
  return db.prepare(`SELECT * FROM poc ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY created_at DESC LIMIT ?`)
    .all(...p, Number(limit));
}

/* ---------------- evidence ---------------- */
export function addEvidenceFile(db, e) {
  const eng = e.engagement_id || ensureEngagement(db, e.engagement || 'default').id;
  const buf = fs.readFileSync(e.file);
  const hash = sha256(buf);
  const evId = id('ev');
  // 复制一份进库目录：原文件被删/被移，证据也不断链
  const storeDir = path.join(homeDir(e.home), 'evidence');
  fs.mkdirSync(storeDir, { recursive: true });
  const stored = path.join(storeDir, evId + (path.extname(e.file) || ''));
  fs.writeFileSync(stored, buf);
  const row = {
    id: evId, engagement_id: eng, kind: e.kind || 'file',
    ref: e.ref || e.file, sha256: hash, bytes: buf.length,
    mime: e.mime || guessMime(e.file), asset_id: e.asset_id || null,
    chain_step_id: e.chain_step_id || null, note: e.note || '', captured_at: now(),
    stored_path: stored,
  };
  db.prepare(`INSERT INTO evidence (id,engagement_id,kind,ref,sha256,bytes,mime,asset_id,chain_step_id,note,captured_at,stored_path)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.kind, row.ref, row.sha256, row.bytes, row.mime,
      row.asset_id, row.chain_step_id, row.note, row.captured_at, row.stored_path);
  return row;
}

/** 补齐历史证据的副本：老记录只有 ref（原路径），没有 stored_path */
export function backfillEvidence(db, { home = undefined } = {}) {
  const rows = db.prepare(`SELECT * FROM evidence`).all();
  const storeDir = path.join(homeDir(home), 'evidence');
  fs.mkdirSync(storeDir, { recursive: true });
  const filled = [], already = [], broken = [], mismatch = [];
  for (const r of rows) {
    const hasCopy = r.stored_path && fs.existsSync(r.stored_path);
    if (hasCopy) { already.push({ id: r.id, path: r.stored_path }); continue; }
    if (!r.ref || !fs.existsSync(r.ref)) { broken.push({ id: r.id, ref: r.ref, bytes: r.bytes }); continue; }
    const buf = fs.readFileSync(r.ref);
    const got = sha256(buf);
    const stored = path.join(storeDir, r.id + (path.extname(r.ref) || ''));
    fs.writeFileSync(stored, buf);
    db.prepare(`UPDATE evidence SET stored_path=? WHERE id=?`).run(stored, r.id);
    if (got === r.sha256) filled.push({ id: r.id, path: stored });
    else mismatch.push({ id: r.id, stored, expected: r.sha256, got });
  }
  logEvent(db, { kind: 'evidence.backfill', subject: 'batch',
    payload: `filled=${filled.length} broken=${broken.length} mismatch=${mismatch.length}` });
  return { total: rows.length, filled, already, broken, mismatch };
}
export function readEvidence(db, evId) {
  const r = db.prepare(`SELECT * FROM evidence WHERE id=?`).get(evId);
  if (!r) throw new Error('没有这条证据: ' + evId);
  for (const p of [r.stored_path, r.ref]) {
    if (p && fs.existsSync(p)) {
      const buf = fs.readFileSync(p);
      return { ...r, from: p, integrity: sha256(buf) === r.sha256, buf };
    }
  }
  return { ...r, from: null, integrity: false, buf: null };
}


export function addEvidenceInline(db, e) {
  const eng = e.engagement_id || ensureEngagement(db, e.engagement || 'default').id;
  const body = String(e.body ?? '');
  const buf = Buffer.from(body, 'utf8');
  const row = {
    id: id('ev'), engagement_id: eng, kind: e.kind || 'note', ref: e.ref || 'inline',
    sha256: sha256(buf), bytes: buf.length, mime: e.mime || 'text/plain',
    asset_id: e.asset_id || null, chain_step_id: e.chain_step_id || null,
    note: e.note || '', captured_at: now(),
  };
  db.prepare(`INSERT INTO evidence (id,engagement_id,kind,ref,sha256,bytes,mime,asset_id,chain_step_id,note,captured_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.kind, row.ref, row.sha256, row.bytes, row.mime,
      row.asset_id, row.chain_step_id, row.note, row.captured_at);
  return row;
}

export function listEvidence(db, { engagement, kind, limit = 200 } = {}) {
  const eng = engagement ? ensureEngagement(db, engagement).id : null;
  const w = [], p = [];
  if (eng) { w.push('engagement_id=?'); p.push(eng); }
  if (kind) { w.push('kind=?'); p.push(kind); }
  return db.prepare(`SELECT * FROM evidence ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY captured_at DESC LIMIT ?`)
    .all(...p, Number(limit));
}

function guessMime(file) {
  const ext = path.extname(file).toLowerCase();
  return ({ '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
    '.webp': 'image/webp', '.gif': 'image/gif', '.txt': 'text/plain',
    '.json': 'application/json', '.html': 'text/html' })[ext] || 'application/octet-stream';
}

/* ---------------- 快照与 diff（持续作业的核心） ---------------- */

/** 资产指纹：把一条资产压成稳定的比较键 */
function assetKey(a) {
  const svc = a.kind === 'service' || a.port ? ':' + (a.port ?? '') : '';
  return [a.kind, a.value + svc, (a.product || '').toLowerCase().slice(0, 40), (a.banner || '').toLowerCase().slice(0, 60)].join('|');
}

export function takeSnapshot(db, { engagement = 'default', name = '' } = {}) {
  const eng = ensureEngagement(db, engagement).id;
  const rows = queryAssets(db, { engagement, limit: 100000 });
  const payload = rows.map((a) => ({
    key: assetKey(a),
    id: a.id, kind: a.kind, value: a.value, port: a.port,
    product: a.product, banner: a.banner, c_segment: a.c_segment,
  }));
  const row = { id: id('snap'), engagement_id: eng, name: name || now().slice(0, 19), taken_at: now(), payload: JSON.stringify(payload) };
  db.prepare(`INSERT INTO snapshot (id,engagement_id,name,taken_at,payload) VALUES (?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.name, row.taken_at, row.payload);
  logEvent(db, { engagementId: eng, kind: 'snapshot.take', subject: row.id, payload: payload.length + ' assets' });
  return { ...row, count: payload.length, payload: undefined };
}

export function listSnapshots(db, { engagement = 'default', limit = 50 } = {}) {
  const eng = ensureEngagement(db, engagement).id;
  return db.prepare(`SELECT id, engagement_id, name, taken_at, LENGTH(payload) bytes FROM snapshot WHERE engagement_id=? ORDER BY taken_at DESC LIMIT ?`)
    .all(eng, Number(limit));
}

function loadSnapshot(db, snapId) {
  const r = db.prepare(`SELECT * FROM snapshot WHERE id=?`).get(snapId);
  if (!r) throw new Error('没有这个快照: ' + snapId);
  return { ...r, items: JSON.parse(r.payload) };
}

/** 两次快照 diff：新增 / 消失 / 变化 */
export function diffSnapshots(db, idA, idB) {
  const A = loadSnapshot(db, idA);
  const B = loadSnapshot(db, idB);
  const mapA = new Map(A.items.map((x) => [x.key.split('|').slice(0, 2).join('|'), x]));
  const mapB = new Map(B.items.map((x) => [x.key.split('|').slice(0, 2).join('|'), x]));
  const added = [], removed = [], changed = [];
  for (const [k, b] of mapB) {
    const a = mapA.get(k);
    if (!a) added.push(b);
    else if (a.key !== b.key) changed.push({ from: a, to: b });
  }
  for (const [k, a] of mapA) if (!mapB.has(k)) removed.push(a);
  return {
    a: { id: A.id, name: A.name, taken_at: A.taken_at, count: A.items.length },
    b: { id: B.id, name: B.name, taken_at: B.taken_at, count: B.items.length },
    added, removed, changed,
    summary: { added: added.length, removed: removed.length, changed: changed.length },
  };
}

/* ---------------- 凭据可达性矩阵 ---------------- */

export function testCredential(db, { credential_id, asset_id, ok, note = '' }) {
  const ex = db.prepare(`SELECT * FROM cred_test WHERE credential_id=? AND asset_id=?`).get(credential_id, asset_id);
  if (ex) {
    db.prepare(`UPDATE cred_test SET ok=?, at=?, note=? WHERE id=?`).run(ok ? 1 : 0, now(), note, ex.id);
  } else {
    db.prepare(`INSERT INTO cred_test (id,credential_id,asset_id,ok,at,note) VALUES (?,?,?,?,?,?)`)
      .run(id('ct'), credential_id, asset_id, ok ? 1 : 0, now(), note);
  }
  return db.prepare(`SELECT * FROM cred_test WHERE credential_id=? AND asset_id=?`).get(credential_id, asset_id);
}

/** 矩阵：行=凭据，列=资产；格=✓可登 / ✗失败 / ·未测 */
export function credMatrix(db, { engagement = 'default' } = {}) {
  const eng = ensureEngagement(db, engagement).id;
  const creds = listCredentials(db, { engagement, limit: 500 });
  const assets = queryAssets(db, { engagement, kind: 'service', limit: 500 });
  const tests = db.prepare(`SELECT * FROM cred_test`).all();
  const cell = (cid, aid) => {
    const t = tests.find((x) => x.credential_id === cid && x.asset_id === aid);
    if (!t) return '·';
    return t.ok ? '✓' : '✗';
  };
  const rows = creds.map((c) => ({
    credential: c.id, username: c.username, kind: c.kind, self_created: c.self_created,
    cells: assets.map((a) => ({ asset: a.id, label: a.value + (a.port ? ':' + a.port : ''), mark: cell(c.id, a.id) })),
    reach: assets.filter((a) => cell(c.id, a.id) === '✓').length,
    tried: assets.filter((a) => cell(c.id, a.id) !== '·').length,
  }));
  return {
    assets: assets.map((a) => ({ id: a.id, label: a.value + (a.port ? ':' + a.port : '') })),
    rows,
    untested_public: rows.filter((r) => r.tried === 0 && !r.self_created).length,
  };
}

/* ---------------- event ---------------- */
export function listEvents(db, { engagement, limit = 100 } = {}) {
  const eng = engagement ? ensureEngagement(db, engagement).id : null;
  return db.prepare(`SELECT * FROM event ${eng ? 'WHERE engagement_id=?' : ''} ORDER BY at DESC LIMIT ?`)
    .all(...(eng ? [eng] : []), Number(limit));
}
