// 报告生成：把台账直接压成一份可交付的 Markdown。
import { ensureEngagement, queryVulns, queryAssets, assetStats, assetTimeline, listCredentials, getChain, searchPoc, listEvidence } from './store.mjs';
import { now } from './db.mjs';

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

function table(headers, rows) {
  if (!rows.length) return '_无_\n';
  const esc = (v) => String(v ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
  return [
    '| ' + headers.join(' | ') + ' |',
    '| ' + headers.map(() => '---').join(' | ') + ' |',
    ...rows.map((r) => '| ' + r.map(esc).join(' | ') + ' |'),
  ].join('\n') + '\n';
}

export function buildReport(db, { engagement = 'default', chains = true, includeSecrets = false } = {}) {
  const eng = ensureEngagement(db, engagement);
  const stats = assetStats(db, engagement);
  const tl = assetTimeline(db, { engagement }).summary;
  const vulns = queryVulns(db, { engagement, limit: 1000 });
  const creds = listCredentials(db, { engagement, limit: 1000 });
  const shells = db.prepare(`SELECT * FROM webshell WHERE engagement_id=? ORDER BY created_at`).all(eng.id);
  const tunnels = db.prepare(`SELECT * FROM tunnel WHERE engagement_id=? ORDER BY created_at`).all(eng.id);
  const pocs = searchPoc(db, { engagement, limit: 500 });
  const evs = listEvidence(db, { engagement, limit: 1000 });
  const chainRows = db.prepare(`SELECT * FROM chain WHERE engagement_id=? ORDER BY created_at`).all(eng.id);
  const assetsById = new Map(queryAssets(db, { engagement, limit: 5000 }).map((a) => [a.id, a]));

  const bySev = SEV_ORDER.map((s) => ({ s, n: vulns.filter((v) => v.severity === s).length }));
  const confirmed = vulns.filter((v) => v.status === 'confirmed');
  const masked = (s) => (includeSecrets ? s : (s ? s.slice(0, 2) + '***' : ''));

  const L = [];
  L.push(`# 作业报告：${eng.name}\n`);
  L.push(`- 生成时间：${now()}`);
  L.push(`- 作业 ID：\`${eng.id}\``);
  L.push(`- 作业人：${eng.operator || '（未填）'}`);
  L.push(`- 授权范围：${eng.scope_note || '（未填 —— 出报告前必须补）'}`);
  L.push('');

  L.push('## 一、成果概览\n');
  L.push(table(['维度', '数量'], [
    ['资产总数', stats.total],
    ['已确认漏洞', confirmed.length],
    ['漏洞记录（含候选）', vulns.length],
    ['凭据', creds.length],
    ['WebShell', shells.length],
    ['隧道', tunnels.length],
    ['POC', pocs.length],
    ['证据', evs.length],
    ['攻击链', chainRows.length],
  ]));

  L.push('## 二、漏洞分级\n');
  L.push(table(['严重级', '数量'], bySev.map((x) => [x.s, x.n])));

  L.push('## 三、资产分布\n');
  L.push(table(['类型', '数量'], stats.byKind.map((r) => [r.kind, r.n])));
  L.push('按 C 段：\n');
  L.push(table(['C 段', '数量'], stats.bySegment.map((r) => [r.c_segment, r.n])));
  L.push('按发现时间（哪天收了多少）：\n');
  L.push(table(['日期', '数量', '类型'], tl.map((d) => [d.day, d.count, d.kinds.join(',')])));

  L.push('## 四、漏洞明细\n');
  L.push(table(['严重级', '状态', '标题', '资产', 'CVE', '证据'],
    vulns.map((v) => [
      v.severity, v.status, v.title,
      assetsById.get(v.asset_id)?.value || v.target || '-',
      v.cve || '-', v.evidence ? (v.evidence.slice(0, 60) + (v.evidence.length > 60 ? '…' : '')) : '-',
    ])));

  L.push('## 五、凭据\n');
  L.push(table(['类型', '用户名', '口令', '来源', '自建(不计分)'],
    creds.map((c) => [c.kind, c.username, masked(c.secret), c.source || '-', c.self_created ? '是' : ''])));

  L.push('## 六、据点\n');
  L.push(table(['WebShell', '类型', '状态', 'URL'], shells.map((s) => ['', s.kind, s.status, s.url])));
  L.push(table(['隧道', '类型', '端口', '端点', '状态'],
    tunnels.map((t) => ['', t.kind, t.listen_port ?? '-', t.endpoint || '-', t.status])));

  if (chains && chainRows.length) {
    L.push('## 七、攻击链\n');
    for (const c of chainRows) {
      const full = getChain(db, c.id);
      L.push(`### ${c.name}\n`);
      L.push(`- 完整度：${full.complete ? '✅ 每步都有实际命令' : '⚠️ 存在缺命令的步骤'}（${full.steps.length} 步，阶段：${full.stages.join(' → ') || '-'}）`);
      L.push('');
      L.push(table(['#', '阶段', '动作', '命令', '结果', '证据'],
        full.steps.map((s) => [
          s.seq, s.stage, s.action,
          s.has_command ? '`' + String(s.command).replace(/\n/g, ' ').slice(0, 80) + '`' : '**（缺）**',
          s.ok ? '成功' : '失败', s.evidence.length,
        ])));
    }
  }

  L.push('## 八、POC\n');
  L.push(table(['归类', '名称', 'CVE', '已验证'],
    pocs.map((p) => [p.category, p.name, p.cve || '-', p.verified ? '是' : ''])));

  L.push('## 九、证据索引\n');
  L.push(table(['类型', '引用', 'SHA-256', '字节'],
    evs.map((e) => [e.kind, e.ref, '`' + e.sha256.slice(0, 16) + '…`', e.bytes])));

  L.push('---\n');
  L.push('> 报告中每条结论均可由 `tai` 台账复现：资产带 `discovered_at`、漏洞带 `evidence`、');
  L.push('> 攻击链每步带 `command`、证据带 `sha256`。');
  return L.join('\n');
}
