// 目标范围守卫：禁扫 TLD / 网段 + 显式 allowlist。
// 立场：每条资产都会进报告，所以入口就拦，不做事后删除。
import net from 'node:net';

export const DEFAULT_DENY_SUFFIXES = [
  '.xn--fiqs8s', '.xn--fiqz9s', '.xn--j6w193g', '.xn--mix082f',
  '.xn--55qx5d', '.xn--io0a7i', '.xn--55qw42g', '.xn--zfr164b',
  '.xn--czru2d', '.xn--hxt814e', '.xn--fiq228c5hs', '.xn--3bst00m',
  '.xn--ses554g', '.xn--0zwm56d', '.xn--g6w251d',
  '.cn', '.中国', '.中國', '.公司', '.网络', '.網絡', '.公益', '.政务', '.购物',
  '.hk', '.香港', '.mo', '.澳门', '.澳門',
];

export const MODES = ['off', 'warn', 'enforce'];

export function normalizeHost(raw) {
  let h = String(raw ?? '').trim().toLowerCase();
  if (!h) return '';
  h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  h = h.replace(/[/?#].*$/, '');
  h = h.replace(/:\d+$/, '');
  h = h.replace(/\.$/, '');
  return h;
}

export function normalizeIpv4(raw) {
  const v = String(raw ?? '').trim();
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some((n) => n < 0 || n > 255)) return null;
  return p.join('.');
}

export function normalizeAssetValue(kind, raw) {
  const v = String(raw ?? '').trim();
  if (kind === 'ip') return normalizeIpv4(v) ?? v;
  if (kind === 'domain') return normalizeHost(v);
  if (kind === 'cidr') {
    const [base, bits] = v.split('/');
    const ip = normalizeIpv4(base);
    return ip ? ip + '/' + (bits || '24') : v;
  }
  if (kind === 'url') {
    try {
      const u = new URL(v);
      return u.protocol + '//' + normalizeHost(u.hostname) + (u.port ? ':' + u.port : '') + u.pathname;
    } catch { return v; }
  }
  return v;
}

export function loadScope(db) {
  const row = db.prepare(`SELECT v FROM meta WHERE k='scope'`).get();
  if (!row) return { mode: 'warn', allow: [], deny: [...DEFAULT_DENY_SUFFIXES] };
  const s = JSON.parse(row.v);
  return {
    mode: MODES.includes(s.mode) ? s.mode : 'warn',
    allow: Array.isArray(s.allow) ? s.allow : [],
    deny: Array.isArray(s.deny) ? s.deny : [...DEFAULT_DENY_SUFFIXES],
  };
}

export function saveScope(db, next) {
  db.prepare(`INSERT INTO meta (k,v) VALUES ('scope',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).run(JSON.stringify(next));
  return next;
}

export function setScopeMode(db, mode) {
  if (!MODES.includes(mode)) throw new Error('mode 只能是 ' + MODES.join(' | '));
  return saveScope(db, { ...loadScope(db), mode });
}

export function addAllow(db, entries) {
  const s = loadScope(db);
  const list = (Array.isArray(entries) ? entries : [entries]).map((e) => String(e).trim()).filter(Boolean);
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
    if (!ip || !net.isIPv4(ip)) return false;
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

/** 判定目标能不能进台账 → { ok, action: allow|warn|block, reason, host, mode } */
export function checkTarget(db, raw, { kind = 'host' } = {}) {
  const scope = loadScope(db);
  const host = kind === 'ip' ? (normalizeIpv4(raw) ?? normalizeHost(raw)) : normalizeHost(raw);
  const res = (action, reason) => ({ ok: action !== 'block', action, reason, host, mode: scope.mode });
  if (!host) return res('block', '空目标');

  // 1) 禁扫后缀：硬线，不受 mode 影响；只有精确白名单能豁免
  const denyHit = scope.deny.find((suf) => {
    const s = String(suf).toLowerCase();
    return host === s.replace(/^\./, '') || host.endsWith(s);
  });
  if (denyHit) {
    const exact = scope.allow.some((a) => !a.includes('/') && matchesEntry(host, a));
    if (!exact) return res('block', '命中禁扫后缀 ' + denyHit + '（如确实是你自己登记的资产，用 tai scope allow ' + host + ' 加入白名单）');
  }

  if (scope.mode === 'off') return res('allow', 'scope=off');

  // 2) 白名单内
  if (scope.allow.some((a) => matchesEntry(host, a))) return res('allow', '在 allowlist 内');

  // 3) 回环 / 私有网段：本地靶场默认放行
  const isLoop = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  const isPriv = net.isIPv4(host) && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host);
  if (isLoop) return res('allow', '回环地址');
  if (isPriv) return res('allow', '私有网段（本地靶场）');

  // 4) 公网且不在白名单
  if (scope.mode === 'enforce') return res('block', '公网目标不在 allowlist（mode=enforce）');
  return res('warn', '公网目标不在 allowlist（mode=warn：放行并记警告）');
}

export function formatScope(db) {
  const s = loadScope(db);
  const out = ['mode = ' + s.mode, 'allow:'];
  if (!s.allow.length) out.push('  （空 —— 公网目标只警告；enforce 下会被拒）');
  else for (const a of s.allow) out.push('  ' + a);
  out.push('deny 后缀：' + s.deny.length + ' 条（.cn/.hk/.mo 及 punycode）');
  return out.join('\n');
}
