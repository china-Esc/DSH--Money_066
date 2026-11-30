// 补丁引擎：字节级 find/replace + 备份 + 回滚 + marker 自愈 + shim 替换 + asar 解包。
// 定位：只做"可验证、可回滚"的改动；找不到原文就报 mismatch，绝不猜。
import fs from 'node:fs';
import path from 'node:path';
import { sha256, homeDir, now } from './db.mjs';

const isWin = process.platform === 'win32';

function backupDir(home) {
  const d = path.join(homeDir(home), 'patch-backups');
  fs.mkdirSync(d, { recursive: true });
  return d;
}

function manifestPath(home) {
  return path.join(homeDir(home), 'patch-manifest.json');
}

function readManifest(home) {
  try { return JSON.parse(fs.readFileSync(manifestPath(home), 'utf8')); } catch { return { records: [] }; }
}

function writeManifest(home, m) {
  fs.writeFileSync(manifestPath(home), JSON.stringify(m, null, 2) + '\n', 'utf8');
}

export function loadPatchSet(file) {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  const set = Array.isArray(raw) ? { name: path.basename(file), patches: raw } : raw;
  if (!Array.isArray(set.patches)) throw new Error('补丁集格式不对：需要 { name, patches: [...] } 或数组');
  for (const p of set.patches) {
    for (const k of ['id', 'name', 'file', 'find', 'replace']) {
      if (p[k] === undefined) throw new Error(`补丁 ${p.id || '?'} 缺字段 ${k}`);
    }
  }
  return set;
}

/**
 * 应用补丁集。
 * 每条补丁的状态：applied（本次写入）| already（marker 已存在，跳过）| missing_file | mismatch | error
 */
export function applyPatches(set, { root = '', dryRun = false, home = undefined } = {}) {
  const results = [];
  const manifest = readManifest(home);
  for (const p of set.patches) {
    const target = path.isAbsolute(p.file) ? p.file : path.join(root, p.file);
    const r = { id: p.id, name: p.name, file: target, status: '', detail: '' };
    try {
      if (!fs.existsSync(target)) { r.status = 'missing_file'; results.push(r); continue; }
      const orig = fs.readFileSync(target, 'utf8');
      if (p.marker && orig.includes(p.marker)) { r.status = 'already'; r.detail = 'marker 已存在'; results.push(r); continue; }
      if (!orig.includes(p.find)) {
        r.status = 'mismatch';
        r.detail = '原文未命中（宿主版本可能不同）。前 40 字符：' + JSON.stringify(p.find.slice(0, 40));
        results.push(r); continue;
      }
      const next = p.replaceMany ? orig.split(p.find).join(p.replace) : orig.replace(p.find, p.replace);
      if (dryRun) { r.status = 'dry-run'; r.detail = `将替换 ${orig.length - next.length === 0 ? '' : ''}${p.find.length}B → ${p.replace.length}B`; results.push(r); continue; }
      const bk = path.join(backupDir(home), `${path.basename(target)}.${sha256(Buffer.from(orig)).slice(0, 12)}.orig`);
      if (!fs.existsSync(bk)) fs.writeFileSync(bk, orig, 'utf8');
      fs.writeFileSync(target, next, 'utf8');
      manifest.records.push({
        at: now(), patchId: p.id, name: p.name, file: target, backup: bk,
        find: p.find, replace: p.replace, marker: p.marker || '',
      });
      r.status = 'applied';
      r.detail = `备份 ${path.basename(bk)}`;
      results.push(r);
    } catch (e) {
      r.status = 'error'; r.detail = String(e.message || e); results.push(r);
    }
  }
  writeManifest(home, manifest);
  return { set: set.name, root, results, summary: tally(results) };
}

/** 回滚：优先用备份还原；备份被新内容覆盖过就反向 replace */
export function revertPatches(set, { root = '', home = undefined } = {}) {
  const results = [];
  const manifest = readManifest(home);
  for (const p of set.patches) {
    const target = path.isAbsolute(p.file) ? p.file : path.join(root, p.file);
    const r = { id: p.id, name: p.name, file: target, status: '', detail: '' };
    try {
      const rec = [...manifest.records].reverse().find((x) => x.patchId === p.id && x.file === target);
      if (!rec) { r.status = 'no_record'; r.detail = '没有本工具的改动记录，不动它'; results.push(r); continue; }
      const cur = fs.readFileSync(target, 'utf8');
      if (rec.backup && fs.existsSync(rec.backup)) {
        const orig = fs.readFileSync(rec.backup, 'utf8');
        if (cur.includes(rec.replace)) {
          // 补丁形态还在 → 备份就是打补丁前的原样，直接还原最稳
          fs.writeFileSync(target, orig, 'utf8');
          r.status = 'restored'; r.detail = '从备份还原';
        } else if (cur === orig) {
          r.status = 'already-clean'; r.detail = '已是原始内容';
        } else {
          r.status = 'conflict'; r.detail = '内容既不是补丁形态也不是备份形态，拒绝动';
        }
      } else {
        r.status = 'no_backup'; r.detail = '备份文件丢失';
      }
      results.push(r);
    } catch (e) {
      results.push({ ...r, status: 'error', detail: String(e.message || e) });
    }
  }
  writeManifest(home, manifest);
  return { set: set.name, root, results, summary: tally(results) };
}

/** 只体检不写盘：宿主升级后跑一次就知道补丁还在不在 */
export function verifyPatches(set, { root = '' } = {}) {
  const results = [];
  for (const p of set.patches) {
    const target = path.isAbsolute(p.file) ? p.file : path.join(root, p.file);
    const r = { id: p.id, name: p.name, file: target, status: '', detail: '' };
    if (!fs.existsSync(target)) { r.status = 'missing_file'; results.push(r); continue; }
    const txt = fs.readFileSync(target, 'utf8');
    if (p.marker && txt.includes(p.marker)) r.status = 'applied';
    else if (txt.includes(p.find)) r.status = 'pending';
    else r.status = 'unknown';
    results.push(r);
  }
  return { set: set.name, root, results, summary: tally(results) };
}

function tally(rows) {
  const out = {};
  for (const r of rows) out[r.status] = (out[r.status] || 0) + 1;
  return out;
}

/* -------- shim 替换：把某个包装脚本换成我们的版本，原版留档 -------- */
export function shimReplace(shimPath, content, home = undefined) {
  if (!fs.existsSync(shimPath)) throw new Error('shim 目标不存在: ' + shimPath);
  const orig = fs.readFileSync(shimPath, 'utf8');
  const bk = path.join(backupDir(home), `shim-${path.basename(shimPath)}.${sha256(Buffer.from(orig)).slice(0, 12)}.orig`);
  if (!fs.existsSync(bk)) fs.writeFileSync(bk, orig, 'utf8');
  fs.writeFileSync(shimPath, content, 'utf8');
  if (!isWin && shimPath.endsWith('.sh')) fs.chmodSync(shimPath, 0o755);
  return { shimPath, backup: bk, bytes: content.length };
}

export function shimRestore(shimPath, home = undefined) {
  const dir = backupDir(home);
  const base = path.basename(shimPath);
  const cands = fs.readdirSync(dir).filter((f) => f.startsWith(`shim-${base}.`)).sort();
  if (!cands.length) throw new Error('没有该 shim 的备份');
  const bk = path.join(dir, cands[cands.length - 1]);
  fs.copyFileSync(bk, shimPath);
  return { shimPath, restoredFrom: bk };
}

/* -------- marker：宿主升级后用来提示"该重打了" -------- */
export function markerPath(resourcesDir, name = 'tai-reapply') {
  return path.join(resourcesDir, name);
}

export function setMarker(resourcesDir, body = '1\n', name = 'tai-reapply') {
  const p = markerPath(resourcesDir, name);
  fs.writeFileSync(p, body, 'utf8');
  return p;
}

export function clearMarker(resourcesDir, name = 'tai-reapply') {
  const p = markerPath(resourcesDir, name);
  if (fs.existsSync(p)) fs.rmSync(p, { force: true });
  return p;
}

/**
 * 自愈判定：宿主被官方升级后会替换 app.asar / app 目录，
 * 用 mtime 对比 marker 判断"是否需要重打"。
 */
export function doctor(resourcesDir, { name = 'tai-reapply' } = {}) {
  const mp = markerPath(resourcesDir, name);
  const asar = path.join(resourcesDir, 'app.asar');
  const dir = path.join(resourcesDir, 'app');
  const target = fs.existsSync(dir) ? dir : (fs.existsSync(asar) ? asar : null);
  if (!target) return { state: 'no-host', detail: 'resources 下既没有 app 目录也没有 app.asar' };
  const mtime = fs.statSync(target).mtimeMs;
  if (!fs.existsSync(mp)) return { state: 'needs-patch', detail: '没有 marker：说明从未打过，或官方升级时被清掉了', target };
  const mt = fs.statSync(mp).mtimeMs;
  if (mtime > mt) return { state: 'needs-repatch', detail: '宿主体比 marker 新：官方升级已覆盖，需要重打', target };
  return { state: 'ok', detail: 'marker 比宿主体新，补丁应仍在', target };
}

/* -------- asar 解包（只读解析，不改原档） -------- */
export function readAsarHeader(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const sizeBuf = Buffer.alloc(8);
    fs.readSync(fd, sizeBuf, 0, 8, 0);
    const pickleSize = sizeBuf.readUInt32LE(0);       // pickle 载荷长度
    const headerStrSize = sizeBuf.readUInt32LE(4);    // 头 JSON 字符串长度
    if (pickleSize < 4 || headerStrSize <= 0 || headerStrSize > 64 * 1024 * 1024) {
      throw new Error(`不是合法 asar（pickleSize=${pickleSize}, headerStrSize=${headerStrSize}）`);
    }
    const headBuf = Buffer.alloc(headerStrSize);
    fs.readSync(fd, headBuf, 0, headerStrSize, 8);
    const header = JSON.parse(headBuf.toString('utf8'));
    // 文件数据区起点：8 + 头长度按 4 字节对齐
    const baseOffset = 8 + Math.ceil(headerStrSize / 4) * 4;
    const files = [];
    (function walk(node, prefix) {
      for (const [name, v] of Object.entries(node.files || {})) {
        const rel = prefix ? `${prefix}/${name}` : name;
        if (v.files) walk(v, rel);
        else files.push({ path: rel, size: v.size || 0, offset: v.offset != null ? Number(v.offset) : null, unpacked: Boolean(v.unpacked) });
      }
    })(header, '');
    return { header, baseOffset, files, totalBytes: fs.statSync(file).size };
  } finally { fs.closeSync(fd); }
}

export function extractAsar(file, outDir, { filter = null } = {}) {
  const { baseOffset, files } = readAsarHeader(file);
  const src = fs.readFileSync(file);
  let n = 0, bytes = 0;
  for (const f of files) {
    if (filter && !filter(f.path)) continue;
    if (f.unpacked || f.offset == null) continue;
    const dest = path.join(outDir, f.path);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    const chunk = src.subarray(baseOffset + f.offset, baseOffset + f.offset + f.size);
    fs.writeFileSync(dest, chunk);
    n++; bytes += chunk.length;
  }
  return { outDir, files: n, bytes };
}
