// 长期作业：状态进 DB，进程崩了/机器重启都能续。不假装"永不中断"，而是"可恢复"。
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { id, now, homeDir } from './db.mjs';

const STALE_MS = 60_000;

export function jobsDir(home) {
  const d = path.join(homeDir(home), 'jobs');
  fs.mkdirSync(d, { recursive: true });
  return d;
}

export function enqueue(db, { name, kind = 'shell', spec, engagement = null, maxAttempts = 3 }) {
  const row = {
    id: id('job'), engagement_id: engagement, name, kind,
    spec: typeof spec === 'string' ? spec : JSON.stringify(spec),
    status: 'queued', attempts: 0, log_path: '', result: '', max_attempts: maxAttempts,
  };
  db.prepare(`INSERT INTO job (id, engagement_id, name, kind, spec, status, attempts) VALUES (?,?,?,?,?,?,?)`)
    .run(row.id, row.engagement_id, row.name, row.kind, row.spec, row.status, row.attempts);
  return list(db, { id: row.id })[0];
}

export function list(db, { id: want, status, engagement, limit = 100 } = {}) {
  const w = [], p = [];
  if (want) { w.push('id=?'); p.push(want); }
  if (status) { w.push('status=?'); p.push(status); }
  if (engagement) { w.push('engagement_id=?'); p.push(engagement); }
  return db.prepare(`SELECT * FROM job ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY rowid DESC LIMIT ?`)
    .all(...p, Number(limit));
}

/** 启动时调用：把上次异常退出留下的 running 收掉 */
export function recoverStale(db, { staleMs = STALE_MS } = {}) {
  const cutoff = new Date(Date.now() - staleMs).toISOString();
  const rows = db.prepare(`SELECT * FROM job WHERE status='running'`).all();
  const touched = [];
  for (const j of rows) {
    const hb = j.heartbeat_at || j.started_at || '';
    if (hb && hb > cutoff) continue;             // 还活着（可能别的 worker 在跑）
    db.prepare(`UPDATE job SET status='interrupted', finished_at=? WHERE id=? AND status='running'`)
      .run(now(), j.id);
    touched.push(j.id);
  }
  return touched;
}

export function resume(db, jobId) {
  const j = db.prepare(`SELECT * FROM job WHERE id=?`).get(jobId);
  if (!j) throw new Error('没有这个作业: ' + jobId);
  if (j.status === 'running') throw new Error('该作业正在跑，不能 resume');
  db.prepare(`UPDATE job SET status='queued', exit_code=NULL, finished_at=NULL WHERE id=?`).run(jobId);
  return list(db, { id: jobId })[0];
}

function heartbeat(db, jobId) {
  db.prepare(`UPDATE job SET heartbeat_at=? WHERE id=?`).run(now(), jobId);
}

function claim(db) {
  const cand = db.prepare(`SELECT id FROM job WHERE status='queued' ORDER BY rowid LIMIT 1`).get();
  if (!cand) return null;
  const upd = db.prepare(`UPDATE job SET status='running', pid=?, started_at=?, heartbeat_at=?, attempts=attempts+1
    WHERE id=? AND status='queued'`).run(process.pid, now(), now(), cand.id);
  if (upd.changes !== 1) return null;
  return db.prepare(`SELECT * FROM job WHERE id=?`).get(cand.id);
}

/** 跑一个作业；返回最终行。日志落盘，不占内存。 */
export function runOne(db, job, { shell = true, home = undefined, timeoutMs = 0 } = {}) {
  const logPath = path.join(jobsDir(home), `${job.id}.log`);
  const fd = fs.openSync(logPath, 'a');
  const write = (tag, buf) => {
    fs.writeSync(fd, `[${now()}] ${tag} ${buf.toString('utf8')}`);
  };
  write('start', `${job.name} :: ${job.spec}\n`);
  const hb = setInterval(() => heartbeat(db, job.id), 2000);
  return new Promise((resolve) => {
    const child = spawn(job.spec, {
      shell, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], env: process.env,
    });
    let out = '';
    const onData = (tag) => (b) => { out += b.toString('utf8'); write(tag, b); };
    child.stdout.on('data', onData('out'));
    child.stderr.on('data', onData('err'));
    let timer = null;
    if (timeoutMs > 0) timer = setTimeout(() => { write('kill', `timeout ${timeoutMs}ms\n`); child.kill(); }, timeoutMs);
    child.on('error', (e) => {
      clearInterval(hb); if (timer) clearTimeout(timer);
      write('error', String(e.message || e) + '\n');
      db.prepare(`UPDATE job SET status='failed', finished_at=?, exit_code=-1, log_path=?, result=? WHERE id=?`)
        .run(now(), logPath, String(e.message || e).slice(0, 2000), job.id);
      fs.closeSync(fd);
      resolve(list(db, { id: job.id })[0]);
    });
    child.on('close', (code) => {
      clearInterval(hb); if (timer) clearTimeout(timer);
      write('exit', `${code}\n`);
      db.prepare(`UPDATE job SET status=?, finished_at=?, exit_code=?, log_path=?, result=? WHERE id=?`)
        .run(code === 0 ? 'done' : 'failed', now(), code, logPath, out.slice(-4000), job.id);
      fs.closeSync(fd);
      resolve(list(db, { id: job.id })[0]);
    });
  });
}

/**
 * worker：循环领取并执行。
 * 机器重启后再起一次，会把 interrupted 的按尝试次数自动重排。
 */
export async function runWorker(db, { once = false, pollMs = 1500, home = undefined, autoRetry = true, maxAttempts = 3 } = {}) {
  const recovered = recoverStale(db);
  if (autoRetry) {
    for (const jid of recovered) {
      const j = db.prepare(`SELECT * FROM job WHERE id=?`).get(jid);
      const max = j.max_attempts || maxAttempts;
      if ((j.attempts || 0) < max) {
        db.prepare(`UPDATE job SET status='queued' WHERE id=?`).run(jid);
      }
    }
  }
  const done = [];
  for (;;) {
    const job = claim(db);
    if (job) {
      const fin = await runOne(db, job, { home });
      done.push(fin);
      if (once) return { recovered, done };
      continue;
    }
    if (once) return { recovered, done };
    await new Promise((r) => setTimeout(r, pollMs));
  }
}

export function tailLog(job, home = undefined, maxBytes = 8000) {
  const p = job.log_path || path.join(jobsDir(home), `${job.id}.log`);
  if (!fs.existsSync(p)) return '';
  const buf = fs.readFileSync(p);
  return buf.subarray(Math.max(0, buf.length - maxBytes)).toString('utf8');
}
