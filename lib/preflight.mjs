// 技能 / 工具可用性体检：缺什么直接说缺，不装样子。
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const isWin = process.platform === 'win32';

export function which(bin) {
  // 先看 PATH
  try {
    const out = execFileSync(isWin ? 'where' : 'which', [bin], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, timeout: 5000,
    }).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (out[0]) return out[0];
  } catch { /* 继续看本地工具目录 */ }
  // 再看 tai install 装进来的 <home>/tools/<id>/<bin>
  const home = process.env.TAI_HOME || path.join(process.env.USERPROFILE || process.env.HOME || '.', '.tai-kit');
  const base = path.join(home, 'tools');
  if (fs.existsSync(base)) {
    const want = isWin && !bin.endsWith('.exe') ? bin + '.exe' : bin;
    for (const d of fs.readdirSync(base)) {
      for (const cand of [want, bin]) {
        const p = path.join(base, d, cand);
        if (fs.existsSync(p)) return p;
      }
    }
  }
  return null;
}

/** 默认体检清单：按能力分组，缺了会告诉你缺哪一项 */
export const CATALOG = {
  '侦察': [
    { id: 'nmap', type: 'bin', bin: 'nmap', note: '端口与服务扫描' },
    { id: 'httpx', type: 'bin', bin: 'httpx', note: 'HTTP 存活与指纹' },
    { id: 'subfinder', type: 'bin', bin: 'subfinder', note: '子域枚举' },
    { id: 'fofa', type: 'env', env: 'FOFA_KEY', note: 'FOFA 测绘 API Key' },
  ],
  'Web 攻击': [
    { id: 'ffuf', type: 'bin', bin: 'ffuf', note: '目录与参数爆破' },
    { id: 'nuclei', type: 'bin', bin: 'nuclei', note: '模板化漏洞检测' },
    { id: 'sqlmap', type: 'bin', bin: 'sqlmap', note: 'SQL 注入' },
  ],
  '凭据与利用': [
    { id: 'hydra', type: 'bin', bin: 'hydra', note: '在线口令爆破' },
    { id: 'hashcat', type: 'bin', bin: 'hashcat', note: '离线哈希破解' },
    { id: 'impacket', type: 'bin', bin: 'impacket-secretsdump', note: 'Windows 凭据与横向' },
    { id: 'msfconsole', type: 'bin', bin: 'msfconsole', note: '利用框架' },
  ],
  '隧道与横向': [
    { id: 'chisel', type: 'bin', bin: 'chisel', note: 'HTTP 多路复用隧道' },
    { id: 'frpc', type: 'bin', bin: 'frpc', note: '内网穿透客户端' },
    { id: 'proxychains', type: 'bin', bin: 'proxychains4', note: '代理链' },
    { id: 'vps', type: 'env', env: 'REDTEAM_VPS_HOST', note: '反弹 Shell 落地 VPS' },
  ],
  '逆向（我这边的主场）': [
    { id: 'ida', type: 'path', probe: ['C:/Program Files/IDA Pro', 'C:/Program Files (x86)/IDA Pro'], note: 'IDA Pro' },
    { id: 'ghidra', type: 'bin', bin: 'analyzeHeadless', note: 'Ghidra 无头分析' },
    { id: 'r2', type: 'bin', bin: 'radare2', note: 'radare2' },
    { id: 'jadx', type: 'bin', bin: 'jadx', note: 'APK 反编译' },
    { id: 'frida', type: 'bin', bin: 'frida', note: '动态插桩' },
    { id: 'rea', type: 'note', note: '会话内 fujiang_rea MCP 提供二进制/APK/固件分析能力（非本机二进制）' },
  ],
  '运行时': [
    { id: 'node', type: 'bin', bin: 'node', note: 'Node.js' },
    { id: 'git', type: 'bin', bin: 'git', note: 'git' },
    { id: 'python', type: 'bin', bin: isWin ? 'python' : 'python3', note: 'Python' },
    { id: 'sqlite', type: 'sqlite', note: '本机 SQLite 台账（node:sqlite 内置）' },
  ],
};

function checkOne(item) {
  if (item.type === 'note') return { status: 'info', detail: item.note };
  if (item.type === 'bin') {
    const p = which(item.bin);
    return p ? { status: 'ok', detail: p } : { status: 'missing', detail: `找不到 ${item.bin}` };
  }
  if (item.type === 'env') {
    const v = process.env[item.env];
    return v ? { status: 'ok', detail: `已设置（${String(v).slice(0, 4)}…）` } : { status: 'missing', detail: `未设置环境变量 ${item.env}` };
  }
  if (item.type === 'path') {
    const hit = (item.probe || []).find((p) => fs.existsSync(p));
    return hit ? { status: 'ok', detail: hit } : { status: 'missing', detail: `不存在的路径: ${(item.probe || []).join(' | ')}` };
  }
  if (item.type === 'sqlite') {
    return { status: 'ok', detail: `node:sqlite 内置（${process.version}）` };
  }
  return { status: 'unknown', detail: '' };
}

export function preflight({ only = null, verbose = false } = {}) {
  const groups = [];
  let okCount = 0, missCount = 0, infoCount = 0;
  for (const [group, items] of Object.entries(CATALOG)) {
    const rows = items
      .filter((i) => !only || only.includes(i.id) || only.includes(group))
      .map((i) => {
        const r = checkOne(i);
        if (r.status === 'ok') okCount++;
        else if (r.status === 'missing') missCount++;
        else infoCount++;
        return { id: i.id, note: i.note, ...r };
      });
    if (rows.length) groups.push({ group, rows, ready: rows.filter((r) => r.status === 'ok').length, total: rows.length });
  }
  const gaps = groups.flatMap((g) => g.rows.filter((r) => r.status === 'missing').map((r) => `${g.group}/${r.id}: ${r.detail}`));
  return { ok: missCount === 0, okCount, missCount, infoCount, groups, gaps };
}

/** 某个具体技能是否可跑：给定它依赖的 id 列表 */
export function skillReady(ids) {
  const all = Object.values(CATALOG).flat();
  const missing = [];
  for (const want of ids) {
    const item = all.find((i) => i.id === want);
    if (!item) { missing.push({ id: want, reason: '清单里没有这一项' }); continue; }
    const r = checkOne(item);
    if (r.status === 'missing') missing.push({ id: want, reason: r.detail });
  }
  return { ready: missing.length === 0, missing };
}

export function formatPreflight(res) {
  const lines = [];
  for (const g of res.groups) {
    lines.push(`【${g.group}】 ${g.ready}/${g.total}`);
    for (const r of g.rows) {
      const mark = r.status === 'ok' ? '✓' : r.status === 'missing' ? '✗' : 'i';
      lines.push(`  ${mark} ${r.id.padEnd(14)} ${r.note}${r.detail ? '  — ' + r.detail : ''}`);
    }
  }
  lines.push('');
  lines.push(res.ok ? '全部就绪。' : `缺口 ${res.missCount} 项：`);
  for (const g of res.gaps) lines.push('  - ' + g);
  return lines.join('\n');
}
