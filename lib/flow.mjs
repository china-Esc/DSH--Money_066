// 作业编排器：把"域名→资产→端口→漏洞→报告"串成一条有依赖、可重试、可续跑的流程。
// 状态落 flow_run / flow_step，所以进程死了重跑 `flow resume` 就能接着走。
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { id, now, homeDir } from './db.mjs';

export function flowLogDir(home) {
  const d = path.join(homeDir(home), 'flow');
  fs.mkdirSync(d, { recursive: true });
  return d;
}

export function loadFlowSpec(file) {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  const spec = Array.isArray(raw) ? { name: path.basename(file, '.json'), steps: raw } : raw;
  if (!Array.isArray(spec.steps) || !spec.steps.length) throw new Error('flow 需要 steps 数组');
  const ids = new Set();
  for (const s of spec.steps) {
    if (!s.id || !s.run) throw new Error('每个 step 需要 id 与 run');
    if (ids.has(s.id)) throw new Error('step id 重复: ' + s.id);
    ids.add(s.id);
  }
  for (const s of spec.steps) {
    for (const need of s.needs || []) {
      if (!ids.has(need)) throw new Error(`step ${s.id} 依赖了不存在的 step: ${need}`);
    }
  }
  // 环检测
  const graph = new Map(spec.steps.map((s) => [s.id, s.needs || []]));
  const state = new Map();
  const visit = (n, stack) => {
    if (state.get(n) === 'done') return;
    if (state.get(n) === 'visiting') throw new Error('依赖成环: ' + [...stack, n].join(' → '));
    state.set(n, 'visiting');
    for (const m of graph.get(n) || []) visit(m, [...stack, n]);
    state.set(n, 'done');
  };
  for (const s of spec.steps) visit(s.id, []);
  return spec;
}

export function createRun(db, spec, { engagement = null } = {}) {
  const runId = id('flow');
  db.prepare(`INSERT INTO flow_run (id,name,engagement_id,status,started_at,spec) VALUES (?,?,?,?,?,?)`)
    .run(runId, spec.name || 'flow', engagement, 'running', now(), JSON.stringify(spec));
  for (const s of spec.steps) {
    db.prepare(`INSERT INTO flow_step (id,run_id,step_id,status) VALUES (?,?,?,?)`)
      .run(id('fs'), runId, s.id, 'pending');
  }
  return runId;
}

export function getRun(db, runId) {
  const run = db.prepare(`SELECT * FROM flow_run WHERE id=?`).get(runId);
  if (!run) throw new Error('没有这个 flow run: ' + runId);
  const steps = db.prepare(`SELECT * FROM flow_step WHERE run_id=? ORDER BY rowid`).all(runId);
  const spec = JSON.parse(run.spec);
  const byStep = new Map(steps.map((s) => [s.step_id, s]));
  return {
    ...run, spec,
    steps: spec.steps.map((d) => {
      const row = byStep.get(d.id) || {};
      return {
        id: d.id, run: d.run, needs: d.needs || [],
        rowId: row.id || null,
        status: row.status || 'pending',
        exit_code: row.exit_code ?? null,
        started_at: row.started_at || null,
        finished_at: row.finished_at || null,
      };
    }),
    progress: {
      total: steps.length,
      done: steps.filter((s) => s.status === 'done').length,
      failed: steps.filter((s) => s.status === 'failed').length,
      pending: steps.filter((s) => s.status === 'pending' || s.status === 'running').length,
    },
  };
}

export function listRuns(db, { limit = 30 } = {}) {
  return db.prepare(`SELECT id,name,status,started_at,finished_at FROM flow_run ORDER BY started_at DESC LIMIT ?`).all(Number(limit));
}

function runShell(command, { cwd, timeoutMs = 0, logPath }) {
  return new Promise((resolve) => {
    const fd = fs.openSync(logPath, 'a');
    fs.writeSync(fd, `\n[${now()}] $ ${command}\n`);
    const child = spawn(command, { shell: true, cwd, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], env: process.env });
    let out = '';
    const onData = (b) => { out += b.toString('utf8'); fs.writeSync(fd, b); };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    let timer = null;
    if (timeoutMs > 0) timer = setTimeout(() => { child.kill(); }, timeoutMs);
    child.on('error', (e) => { if (timer) clearTimeout(timer); fs.closeSync(fd); resolve({ code: -1, out: String(e.message || e) }); });
    child.on('close', (code) => { if (timer) clearTimeout(timer); fs.writeSync(fd, `[${now()}] exit ${code}\n`); fs.closeSync(fd); resolve({ code, out }); });
  });
}

/**
 * 执行（或续跑）一条 flow。返回最终状态。
 * 只跑 needs 全部 done 的 pending 步骤；失败则整条停（除非 step.continueOnError）。
 */
export async function executeRun(db, runId, { home = undefined, cwd = process.cwd(), until = null, log = () => {} } = {}) {
  const state = getRun(db, runId);
  const spec = state.spec;
  const byId = new Map(spec.steps.map((s) => [s.id, s]));
  const stepRow = (sid) => db.prepare(`SELECT * FROM flow_step WHERE run_id=? AND step_id=?`).get(runId, sid);
  const setStep = (sid, fields) => {
    const cur = stepRow(sid);
    const keys = Object.keys(fields);
    db.prepare(`UPDATE flow_step SET ${keys.map((k) => k + '=?').join(',')} WHERE id=?`)
      .run(...keys.map((k) => fields[k]), cur.id);
  };

  const logDir = flowLogDir(home);
  let guard = 0;
  for (;;) {
    if (guard++ > spec.steps.length * 4 + 10) throw new Error('flow 执行步数异常（可能依赖判定有误）');
    // 找出可执行的
    const ready = spec.steps.filter((s) => {
      const row = stepRow(s.id);
      if (row.status !== 'pending') return false;
      return (s.needs || []).every((n) => stepRow(n).status === 'done');
    });
    if (!ready.length) {
      // 没有可执行的了：要么全完成，要么被卡住
      const rows = spec.steps.map((s) => stepRow(s.id));
      if (rows.every((r) => r.status === 'done' || r.status === 'skipped')) {
        db.prepare(`UPDATE flow_run SET status='done', finished_at=? WHERE id=?`).run(now(), runId);
        return { runId, status: 'done', ...getRun(db, runId).progress };
      }
      if (rows.some((r) => r.status === 'failed')) {
        db.prepare(`UPDATE flow_run SET status='failed', finished_at=? WHERE id=?`).run(now(), runId);
        return { runId, status: 'failed', ...getRun(db, runId).progress };
      }
      // 有 pending 但依赖永远不满足 → 跳过剩余
      for (const s of spec.steps) if (stepRow(s.id).status === 'pending') setStep(s.id, { status: 'skipped' });
      db.prepare(`UPDATE flow_run SET status='blocked', finished_at=? WHERE id=?`).run(now(), runId);
      return { runId, status: 'blocked', ...getRun(db, runId).progress };
    }

    const step = ready[0];
    if (until && step.id === until) { log('到达 --until，停止'); return { runId, status: 'stopped', ...getRun(db, runId).progress }; }

    setStep(step.id, { status: 'running', started_at: now() });
    log(`▶ ${step.id}: ${step.run}`);
    const logPath = path.join(logDir, `${runId}-${step.id}.log`);
    let attempt = 0, res;
    const maxTry = 1 + Number(step.retry || 0);
    for (; attempt < maxTry; attempt++) {
      res = await runShell(step.run, { cwd: step.cwd || cwd, timeoutMs: step.timeout_ms || 0, logPath });
      if (res.code === 0 || step.allowFail) break;
      if (attempt + 1 < maxTry) log(`  失败 exit=${res.code}，重试 ${attempt + 1}/${maxTry - 1}`);
    }
    const okStep = res.code === 0 || Boolean(step.allowFail);
    setStep(step.id, {
      status: okStep ? 'done' : 'failed',
      exit_code: res.code,
      finished_at: now(),
    });
    log(`${okStep ? '✓' : '✗'} ${step.id} exit=${res.code}`);
    if (!okStep && !byId.get(step.id).continueOnError) {
      db.prepare(`UPDATE flow_run SET status='failed', finished_at=? WHERE id=?`).run(now(), runId);
      return { runId, status: 'failed', failedStep: step.id, ...getRun(db, runId).progress };
    }
  }
}

export async function resumeRun(db, runId, opts = {}) {
  // 把失败的步骤重排回 pending（running 的也重置，因为上次进程已经死了）
  db.prepare(`UPDATE flow_step SET status='pending' WHERE run_id=? AND status IN ('failed','running')`).run(runId);
  db.prepare(`UPDATE flow_run SET status='running', finished_at=NULL WHERE id=?`).run(runId);
  return executeRun(db, runId, opts);
}
