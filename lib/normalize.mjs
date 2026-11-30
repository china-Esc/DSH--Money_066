// 资产值规整：落库前把同一资产的不同写法收敛成一种。
// 只做规范化，不做任何放行/拦截判定。

export function normalizeHost(raw) {
  let h = String(raw ?? '').trim().toLowerCase();
  if (!h) return '';
  h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');   // 去 scheme
  h = h.replace(/[/?#].*$/, '');                  // 去路径/查询/锚点
  h = h.replace(/:\d+$/, '');                     // 去端口
  h = h.replace(/\.$/, '');                       // 去尾点
  return h;
}

export function normalizeIpv4(raw) {
  const v = String(raw ?? '').trim();
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some((n) => n < 0 || n > 255)) return null;
  return p.join('.');                             // 010.000.000.088 → 10.0.0.88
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
