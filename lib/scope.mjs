// 目标范围守卫：三档模式，默认「红队模式」（全放行）。
//
//   red        红队模式（默认）：不做任何拦截，本地靶场不该被拦
//   range      靶场模式：放行回环 + 私有段 + allowlist，其余拒绝
//   whitelist  白名单模式：只放行 allowlist，其余全拒（回环/私网也要显式加白名单）
//
// 资产值规整在 lib/normalize.mjs，与本文件无关。

import { normalizeIpv4, normalizeHost } from './normalize.mjs';

export const MODES = ['red', 'range', 'whitelist'];

export const MODE_TITLES = {
  red: '红队模式',
  range: '靶场模式',
  whitelist: '白名单模式',
};

export const DEFAULT_MODE = 'red';

export function loadScope(db) {
  const row = db.prepare(`SELECT v FROM meta WHERE k='scope'`).get();
  if (!row) return { mode: DEFAULT_MODE, allow: [] };
  let s;
  try { s = JSON.parse(row.v); } catch { return { mode: DEFAULT_MODE, allow: [] }; }
  return {
    mode: MODES.includes(s.mode) ? s.mode : DEFAULT_MODE,
    allow: Array.isArray(s.allow) ? s.allow : [],
  };
}

export function saveScope(db, next) {
  const clean = {
    mode: MODES.includes(next.mode) ? next.mode : DEFAULT_MODE,
    allow: Array.isArray(next.allow) ? next.allow : [],
  };
  db.prepare(`INSERT INTO meta (k,v) VALUES ('scope',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`)
    .run(JSON.stringify(clean));
  return clean;
}

export function setScopeMode(db, mode) {
  if (!MODES.includes(mode)) {
    throw new Error('mode 只能是 ' + MODES.map((m) => `${m}(${MODE_TITLES[m]})`).join(' / '));
  }
  return saveScope(db, { ...loadScope(db), mode });
}

export function addAllow(db, entries) {
  const s = loadScope(db);
  const list = (Array.isArray(entries) ? entries : [entries])
    .flatMap((e) => String(e ?? '').split(','))
    .map((e) => e.trim())
    .filter(Boolean);
  return saveScope(db, { ...s, allow: [...new Set([...s.allow, ...list])] });
}

export function removeAllow(db, entry) {
  const s = loadScope(db);
  return saveScope(db, { ...s, allow: s.allow.filter((a) => a !== entry) });
}

function isInCidr(ip, cidr) {
  const [base, bitsRaw] = String(cidr).split('/');
  const bits = Number(bitsRaw ?? 32);
  const toInt = (s) => s.split('.').reduce((a, x) => ((a << 8) + Number(x)) >>> 0, 0);
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(base) & mask);
}

export function matchesEntry(host, entry) {
  const e = String(entry || '').trim().toLowerCase();
  if (!e) return false;
  if (e.includes('/')) {
    const ip = normalizeIpv4(host);
    if (!ip) return false;
    const base = normalizeIpv4(e.split('/')[0]);
    return base ? isInCidr(ip, base + '/' + (e.split('/')[1] || '32')) : false;
  }
  if (e.startsWith('.')) return host === e.slice(1) || host.endsWith(e);
  if (e.includes('*')) {
    const re = new RegExp('^' + e.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^.]+') + '$');
    return re.test(host);
  }
  return host === e;
}

/** 回环：localhost / ::1 / 127.0.0.0/8 */
function isLoopback(host) {
  if (host === 'localhost' || host === '::1' || host === '[::1]') return true;
  const ip = normalizeIpv4(host);
  return Boolean(ip && ip.startsWith('127.'));
}

/** 私有段：10/8 · 172.0–31 · 192.168/16 */
function isPrivateNet(host) {
  const ip = normalizeIpv4(host);
  if (!ip) return false;
  const [a, b] = ip.split('.').map(Number);
  if (a === 10) return true;
  if (a === 172 && b >= 0 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

/**
 * 判定目标能不能进台账。
 * @returns {{ ok, action: 'allow'|'block', reason, host, mode }}
 */
export function checkTarget(db, raw, { kind = 'host' } = {}) {
  const scope = loadScope(db);
  const host = kind === 'ip' ? (normalizeIpv4(raw) ?? normalizeHost(raw)) : normalizeHost(raw);
  const res = (action, reason) => ({ ok: action !== 'block', action, reason, host, mode: scope.mode });

  if (!host) return res('block', '空目标');

  // 红队模式：全放行
  if (scope.mode === 'red') return res('allow', '红队模式：不做范围限制');

  // 显式白名单优先（两种限制模式下都生效）
  if (scope.allow.some((a) => matchesEntry(host, a))) return res('allow', '在 allowlist 内');

  if (scope.mode === 'range') {
    if (isLoopback(host)) return res('allow', '回环地址');
    if (isPrivateNet(host)) return res('allow', '私有网段');
    return res('block', '靶场模式：公网目标需加 allowlist（tai scope allow <目标>）');
  }

  // whitelist
  return res('block', '白名单模式：只放行 allowlist（tai scope allow <目标>）');
}

export function formatScope(db) {
  const s = loadScope(db);
  const out = [`mode = ${s.mode}（${MODE_TITLES[s.mode]}）`];
  out.push('');
  out.push('三档说明：');
  out.push('  red        红队模式（默认）：不做任何拦截');
  out.push('  range      靶场模式：回环 + 私有段（10/8 · 172.0-31 · 192.168/16）+ allowlist');
  out.push('  whitelist  白名单模式：只放行 allowlist');
  out.push('');
  out.push('allowlist：');
  if (!s.allow.length) out.push('  （空）');
  else for (const a of s.allow) out.push('  ' + a);
  return out.join('\n');
}
