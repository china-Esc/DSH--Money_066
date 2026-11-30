// 持久层：一个 SQLite 文件装下整条作业链的全部事实。
// 不引第三方依赖，用 Node 原生 node:sqlite。
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_HOME = process.env.TAI_HOME || path.join(
  process.env.USERPROFILE || process.env.HOME || '.', '.tai-kit'
);

export function homeDir(home = DEFAULT_HOME) {
  fs.mkdirSync(home, { recursive: true });
  return home;
}

export function dbPath(home = DEFAULT_HOME) {
  return path.join(homeDir(home), 'tai.db');
}

export function openDb(home = DEFAULT_HOME) {
  const file = dbPath(home);
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  migrate(db);
  return db;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT
);

-- 作业（一次授权范围内的整体任务）
CREATE TABLE IF NOT EXISTS engagement (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  scope_note TEXT DEFAULT '',
  operator TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

-- 资产：domain / ip / cidr / cert / service / url
CREATE TABLE IF NOT EXISTS asset (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  title TEXT DEFAULT '',
  c_segment TEXT DEFAULT '',
  port INTEGER,
  proto TEXT DEFAULT '',
  banner TEXT DEFAULT '',
  product TEXT DEFAULT '',
  version TEXT DEFAULT '',
  source TEXT DEFAULT '',
  discovered_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  notes TEXT DEFAULT '',
  UNIQUE (engagement_id, kind, value, port)
);

-- 资产关系边：resolves / contains / hosts / cert_for / redirects / depends
CREATE TABLE IF NOT EXISTS asset_link (
  id TEXT PRIMARY KEY,
  from_id TEXT NOT NULL,
  to_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  note TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE (from_id, to_id, relation)
);

CREATE TABLE IF NOT EXISTS vuln (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  asset_id TEXT,
  title TEXT NOT NULL,
  severity TEXT DEFAULT 'info',
  status TEXT DEFAULT 'candidate',
  cve TEXT DEFAULT '',
  target TEXT DEFAULT '',
  evidence TEXT DEFAULT '',
  verified_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credential (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  asset_id TEXT,
  kind TEXT DEFAULT 'password',
  username TEXT DEFAULT '',
  secret TEXT DEFAULT '',
  source TEXT DEFAULT '',
  self_created INTEGER DEFAULT 0,
  note TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webshell (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  asset_id TEXT,
  url TEXT NOT NULL,
  kind TEXT DEFAULT 'other',
  status TEXT DEFAULT 'live',
  note TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tunnel (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  entry_asset_id TEXT,
  kind TEXT DEFAULT 'other',
  listen_port INTEGER,
  endpoint TEXT DEFAULT '',
  status TEXT DEFAULT 'up',
  note TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

-- 攻击链（接线板）
CREATE TABLE IF NOT EXISTS chain (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  name TEXT NOT NULL,
  note TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chain_step (
  id TEXT PRIMARY KEY,
  chain_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  stage TEXT NOT NULL,
  action TEXT NOT NULL,
  command TEXT DEFAULT '',
  asset_id TEXT,
  vuln_id TEXT,
  credential_id TEXT,
  tunnel_id TEXT,
  ok INTEGER DEFAULT 1,
  note TEXT DEFAULT '',
  at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS poc (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  category TEXT DEFAULT 'other',
  name TEXT NOT NULL,
  cve TEXT DEFAULT '',
  path TEXT DEFAULT '',
  content TEXT DEFAULT '',
  verified INTEGER DEFAULT 0,
  created_at TEXT NOT NULL
);

-- 证据：screenshot / http / file / note
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  ref TEXT DEFAULT '',
  sha256 TEXT DEFAULT '',
  bytes INTEGER DEFAULT 0,
  mime TEXT DEFAULT '',
  asset_id TEXT,
  chain_step_id TEXT,
  note TEXT DEFAULT '',
  captured_at TEXT NOT NULL
);

-- 长期作业：跨重启续跑
CREATE TABLE IF NOT EXISTS job (
  id TEXT PRIMARY KEY,
  engagement_id TEXT,
  name TEXT NOT NULL,
  kind TEXT DEFAULT 'shell',
  spec TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  pid INTEGER,
  attempts INTEGER DEFAULT 0,
  started_at TEXT,
  heartbeat_at TEXT,
  finished_at TEXT,
  exit_code INTEGER,
  log_path TEXT DEFAULT '',
  result TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS event (
  id TEXT PRIMARY KEY,
  engagement_id TEXT,
  at TEXT NOT NULL,
  kind TEXT NOT NULL,
  actor TEXT DEFAULT '',
  subject TEXT DEFAULT '',
  payload TEXT DEFAULT ''
);

-- 角色提示词自定义覆盖（有行=自定义，无行=用内置）
CREATE TABLE IF NOT EXISTS role_prompt (
  role TEXT PRIMARY KEY,
  text TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  operator TEXT DEFAULT ''
);

-- 会话接线板：被控端 check-in 与任务下发
CREATE TABLE IF NOT EXISTS beacon (
  id TEXT PRIMARY KEY,
  label TEXT DEFAULT '',
  host TEXT DEFAULT '',
  last_seen TEXT NOT NULL,
  created_at TEXT NOT NULL,
  note TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS beacon_task (
  id TEXT PRIMARY KEY,
  beacon_id TEXT NOT NULL,
  command TEXT NOT NULL,
  status TEXT DEFAULT 'pending',
  output TEXT DEFAULT '',
  exit_code INTEGER,
  created_at TEXT NOT NULL,
  delivered_at TEXT,
  done_at TEXT
);

-- 资产快照：两次 recon 之间做 diff
CREATE TABLE IF NOT EXISTS snapshot (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  name TEXT DEFAULT '',
  taken_at TEXT NOT NULL,
  payload TEXT NOT NULL
);

-- 凭据可达性矩阵：哪个凭据能登哪台机
CREATE TABLE IF NOT EXISTS cred_test (
  id TEXT PRIMARY KEY,
  credential_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  ok INTEGER NOT NULL,
  at TEXT NOT NULL,
  note TEXT DEFAULT '',
  UNIQUE (credential_id, asset_id)
);

-- 出网作业流（编排器）的步骤状态
CREATE TABLE IF NOT EXISTS flow_run (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  engagement_id TEXT,
  status TEXT NOT NULL DEFAULT 'running',
  started_at TEXT NOT NULL,
  finished_at TEXT,
  spec TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flow_step (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  step_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  job_id TEXT,
  exit_code INTEGER,
  started_at TEXT,
  finished_at TEXT,
  UNIQUE (run_id, step_id)
);

CREATE INDEX IF NOT EXISTS idx_asset_eng ON asset(engagement_id);
CREATE INDEX IF NOT EXISTS idx_asset_disc ON asset(discovered_at);
CREATE INDEX IF NOT EXISTS idx_vuln_eng ON vuln(engagement_id);
CREATE INDEX IF NOT EXISTS idx_ev_eng ON evidence(engagement_id);
CREATE INDEX IF NOT EXISTS idx_step_chain ON chain_step(chain_id, seq);
CREATE INDEX IF NOT EXISTS idx_job_status ON job(status);
`;

/** 加列（幂等）：老库原地升级用 */
export function ensureColumn(db, table, column, ddl) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
  if (!cols.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${ddl}`);
}

function migrate(db) {
  db.exec(SCHEMA);
  ensureColumn(db, 'evidence', 'stored_path', 'TEXT DEFAULT ""');
  ensureColumn(db, 'asset', 'first_seen_snapshot', 'TEXT DEFAULT ""');
  const row = db.prepare(`SELECT v FROM meta WHERE k = 'schema'`).get();
  if (!row) db.prepare(`INSERT INTO meta (k, v) VALUES (?, ?)`).run('schema', '2');
}

export const now = () => new Date().toISOString();
export const id = (prefix) => `${prefix}_${crypto.randomBytes(6).toString('hex')}`;

export function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/** /24 for IPv4；IPv6 取前 4 段 */
export function cSegmentOf(value) {
  const v = String(value || '').trim();
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) return `${m[1]}.${m[2]}.${m[3]}.0/24`;
  if (v.includes(':')) return v.split(':').slice(0, 4).join(':') + '::/64';
  return '';
}

export function logEvent(db, { engagementId = null, kind, actor = '', subject = '', payload = '' }) {
  db.prepare(`INSERT INTO event (id, engagement_id, at, kind, actor, subject, payload)
              VALUES (?, ?, ?, ?, ?, ?, ?)`)
    .run(id('ev'), engagementId, now(), kind, actor, subject,
      typeof payload === 'string' ? payload : JSON.stringify(payload));
}

/* 当前作业：让 `eng new` / `eng use` 真正生效，不用每条命令都带 --eng */
export function getMeta(db, k, def = '') {
  const row = db.prepare(`SELECT v FROM meta WHERE k=?`).get(k);
  return row ? row.v : def;
}

export function setMeta(db, k, v) {
  db.prepare(`INSERT INTO meta (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).run(k, String(v));
  return v;
}
