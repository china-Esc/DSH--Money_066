#!/usr/bin/env node
// MCP stdio server：把 tai-kit 的台账能力变成 agent 的原生工具。
// 传输：JSON-RPC 2.0，逐行（newline-delimited）。
import { openDb, setMeta } from '../lib/db.mjs';
import * as S from '../lib/store.mjs';
import * as R from '../lib/roles.mjs';
import * as P from '../lib/preflight.mjs';
import * as RP from '../lib/report.mjs';
import * as JB from '../lib/jobs.mjs';
import * as SK from '../lib/skills.mjs';
import * as CR from '../lib/crypto.mjs';
import * as SC from '../lib/scope.mjs';
import * as FL from '../lib/flow.mjs';
import * as IN from '../lib/install.mjs';

const HOME = process.env.TAI_HOME || undefined;
const db = openDb(HOME);

const S_ = (desc, props = {}, required = []) => ({ type: 'object', description: desc, properties: props, required });
const str = (d) => ({ type: 'string', description: d });
const num = (d) => ({ type: 'number', description: d });
const bool = (d) => ({ type: 'boolean', description: d });

const TOOLS = [
  ['tai_eng_list', '列出所有作业（engagement）', S_('无参数'), () => S.listEngagements(db)],
  ['tai_eng_new', '新建作业', S_('新建', { name: str('作业名'), scope: str('授权范围说明'), operator: str('操作员') }, ['name']),
    ({ name, scope, operator }) => {
      const e = S.ensureEngagement(db, name, operator || '');
      if (scope) db.prepare(`UPDATE engagement SET scope_note=? WHERE id=?`).run(scope, e.id);
      setMeta(db, 'current_eng', e.name);   // 后续不带 engagement 的调用默认落到这里
      return e;
    }],

  ['tai_asset_add', '登记资产；同 (kind,value,port) 幂等合并', S_('资产',
    { engagement: str('作业名，默认 default'), kind: str('domain|ip|cidr|cert|service|url'), value: str('值'),
      port: num('端口（service 用）'), title: str('标题'), banner: str('banner'), product: str('产品'),
      version: str('版本'), source: str('来源，如 crt.sh/fofa/nmap'), notes: str('备注') }, ['kind', 'value']),
    (a) => S.addAsset(db, { ...a })],

  ['tai_asset_query', '查询资产', S_('查询',
    { engagement: str('作业名'), kind: str('类型过滤'), seg: str('C 段过滤'), q: str('关键词'), limit: num('上限') }),
    ({ seg, ...a }) => S.queryAssets(db, { ...a, c_segment: seg })],

  ['tai_asset_stats', '资产统计（按类型 / C 段）', S_('统计', { engagement: str('作业名') }),
    ({ engagement }) => S.assetStats(db, engagement || 'default')],

  ['tai_asset_graph', '资产关系图谱（域名↔IP↔C段↔证书↔服务）', S_('图谱',
    { from: str('起点 assetId；不填则整张图'), engagement: str('作业名'), depth: num('深度，默认 3') }),
    ({ from, engagement, depth }) => S.assetGraph(db, { from: from || null, engagement: from ? null : (engagement || 'default'), depth })],

  ['tai_asset_timeline', '按天看资产收集量（哪天收了多少）', S_('时间线', { engagement: str('作业名'), day: str('某一天，下钻到条目') }),
    ({ engagement, day }) => S.assetTimeline(db, { engagement: engagement || 'default', day: day || null })],

  ['tai_asset_link', '连接两个资产（resolves/contains/hosts/cert_for/redirects/depends）', S_('建边',
    { from_id: str('起点 id'), to_id: str('终点 id'), relation: str('关系'), note: str('备注') }, ['from_id', 'to_id', 'relation']),
    ({ from_id, to_id, relation, note }) => S.linkAssets(db, from_id, to_id, relation, note || '')],

  ['tai_vuln_add', '记录漏洞；带 cve+asset_id 时幂等', S_('漏洞',
    { engagement: str('作业名'), title: str('标题'), severity: str('critical|high|medium|low|info'),
      status: str('candidate|confirmed'), cve: str('CVE 编号'), asset_id: str('关联资产'),
      target: str('目标'), evidence: str('证据（请求/响应/说明）') }, ['title']),
    (v) => S.addVuln(db, { ...v })],

  ['tai_vuln_query', '查询漏洞', S_('查询', { engagement: str('作业名'), severity: str('严重级'), status: str('状态') }),
    (a) => S.queryVulns(db, { ...a })],

  ['tai_cred_add', '记录凭据；self_created=true 表示自己注册的（不计分）', S_('凭据',
    { engagement: str('作业名'), username: str('用户名'), secret: str('口令/哈希'), kind: str('password|hash|key'),
      asset_id: str('关联资产'), source: str('来源'), self_created: bool('是否自己注册'), note: str('备注') }),
    (c) => S.addCredential(db, { ...c })],

  ['tai_cred_list', '列出凭据', S_('列表', { engagement: str('作业名') }),
    ({ engagement }) => S.listCredentials(db, { engagement: engagement || 'default' })],

  ['tai_webshell_add', '登记 WebShell', S_('据点',
    { engagement: str('作业名'), url: str('URL'), kind: str('behinder|godzilla|antsword|other'),
      asset_id: str('关联资产'), note: str('备注') }, ['url']),
    (w) => S.addWebshell(db, { ...w })],

  ['tai_tunnel_add', '登记隧道', S_('隧道',
    { engagement: str('作业名'), kind: str('chisel|frp|suo5|ssh|other'), listen_port: num('本地端口'),
      endpoint: str('端点'), entry_asset_id: str('入口资产'), note: str('备注') }),
    (t) => S.addTunnel(db, { ...t })],

  ['tai_chain_new', '新建攻击链（接线板）', S_('建链', { engagement: str('作业名'), name: str('名称'), note: str('备注') }, ['name']),
    (c) => S.addChain(db, { ...c })],

  ['tai_chain_step', '给攻击链追加一步（务必写 command，报告要复现）', S_('加步',
    { chain_id: str('链 id'), stage: str('recon|internet|boundary|internal|target'), action: str('动作说明'),
      command: str('实际命令原文'), asset_id: str('关联资产'), vuln_id: str('关联漏洞'),
      credential_id: str('关联凭据'), tunnel_id: str('关联隧道'), ok: bool('是否成功'), note: str('备注') },
    ['chain_id', 'action']),
    (s) => S.addChainStep(db, { ...s })],

  ['tai_chain_get', '看一条攻击链的完整度与每步命令', S_('读链', { chain_id: str('链 id') }, ['chain_id']),
    ({ chain_id }) => S.getChain(db, chain_id)],

  ['tai_poc_add', '登记 POC', S_('POC',
    { engagement: str('作业名'), name: str('名称'), category: str('归类'), cve: str('CVE'),
      path: str('文件路径'), content: str('内容'), verified: bool('已验证') }, ['name']),
    (p) => S.addPoc(db, { ...p })],

  ['tai_poc_search', '搜 POC', S_('搜索', { engagement: str('作业名'), q: str('关键词'), category: str('归类') }),
    (a) => S.searchPoc(db, { ...a })],

  ['tai_evidence_add_file', '把文件作为证据入库（自动算 sha256）', S_('证据',
    { engagement: str('作业名'), file: str('绝对路径'), kind: str('screenshot|http|file'),
      note: str('说明'), asset_id: str('关联资产'), chain_step_id: str('关联步骤') }, ['file']),
    (e) => S.addEvidenceFile(db, { ...e })],

  ['tai_evidence_add_note', '把一段文本作为证据入库（自动算 sha256）', S_('文本证据',
    { engagement: str('作业名'), body: str('内容'), note: str('说明'), asset_id: str('关联资产') }, ['body']),
    (e) => S.addEvidenceInline(db, { ...e, kind: 'note' })],

  ['tai_evidence_list', '列出证据', S_('列表', { engagement: str('作业名'), kind: str('类型') }),
    ({ engagement, kind }) => S.listEvidence(db, { engagement: engagement || 'default', kind })],

  ['tai_role_list', '列出 6 个角色及其提示词状态', S_('无参数'), () => R.listRoles(db)],
  ['tai_role_view', '切角色视角：返回该角色完整提示词', S_('角色', { role: str('plan|recon|assess|vuln-scan|exploit|internal') }, ['role']),
    ({ role }) => R.roleView(db, role)],
  ['tai_role_set', '覆盖某角色提示词（存 DB，可回滚）', S_('改', { role: str('角色'), text: str('新提示词'), operator: str('操作员') }, ['role', 'text']),
    ({ role, text, operator }) => R.setRolePrompt(db, role, text, operator || '')],
  ['tai_role_reset', '回滚角色提示词到内置（role=all 全回滚）', S_('回滚', { role: str('角色或 all') }, ['role']),
    ({ role }) => R.resetRolePrompt(db, role)],

  ['tai_preflight', '技能/工具可用性体检：缺什么直接说', S_('无参数'), () => P.preflight()],

  ['tai_report', '生成作业报告 Markdown', S_('报告', { engagement: str('作业名'), secrets: bool('是否包含明文口令') }),
    ({ engagement, secrets }) => ({ markdown: RP.buildReport(db, { engagement: engagement || 'default', includeSecrets: Boolean(secrets) }) })],

  ['tai_job_enqueue', '入队长期作业（跨重启可续）', S_('入队', { name: str('名称'), spec: str('要跑的命令'), kind: str('shell') }, ['spec']),
    ({ name, spec, kind }) => JB.enqueue(db, { name: name || spec.slice(0, 40), spec, kind: kind || 'shell' })],
  ['tai_job_list', '列作业', S_('列表', { status: str('queued|running|done|failed|interrupted') }),
    ({ status }) => JB.list(db, { status })],
  ['tai_job_resume', '重排一个中断的作业', S_('续跑', { id: str('作业 id') }, ['id']),
    ({ id }) => JB.resume(db, id)],
  ['tai_job_log', '看作业日志尾部', S_('日志', { id: str('作业 id') }, ['id']),
    ({ id }) => { const j = JB.list(db, { id })[0]; if (!j) throw new Error('没有这个作业'); return { job: j, log: JB.tailLog(j, HOME) }; }],

  ['tai_beacon_list', '列出上线的会话', S_('无参数'), () => db.prepare(`SELECT * FROM beacon ORDER BY last_seen DESC`).all()],
  ['tai_beacon_task', '给会话下发命令', S_('下发', { beacon_id: str('会话 id'), command: str('命令') }, ['beacon_id', 'command']),
    ({ beacon_id, command }) => {
      const t = { id: `bt_${Math.random().toString(16).slice(2, 14)}`, beacon_id, command, status: 'pending', created_at: new Date().toISOString() };
      db.prepare(`INSERT INTO beacon_task (id,beacon_id,command,status,created_at) VALUES (?,?,?,?,?)`).run(t.id, t.beacon_id, t.command, 'pending', t.created_at);
      return t;
    }],
  ['tai_scope_show', '看当前三档模式与 allowlist', S_('无参数'), () => SC.loadScope(db)],
  ['tai_scope_mode', '设置模式：red 红队模式（默认，不拦）/ range 靶场模式（不拦）/ whitelist 白名单模式（只放行 allowlist）', S_('模式', { mode: str('red|range|whitelist') }, ['mode']),
    ({ mode }) => SC.setScopeMode(db, mode)],
  ['tai_scope_allow', '把目标加入 allowlist（cidr / 精确主机 / .后缀 / 通配）', S_('加入', { entries: str('逗号分隔') }, ['entries']),
    ({ entries }) => SC.addAllow(db, String(entries).split(',').map((s2) => s2.trim()).filter(Boolean))],
  ['tai_scope_check', '判定一个目标能不能进台账（按当前模式）', S_('判定', { target: str('IP 或主机'), kind: str('host|ip') }, ['target']),
    ({ target, kind }) => SC.checkTarget(db, target, { kind: kind || 'host' })],

  ['tai_crypt_status', '凭据加密状态（密钥来源 / 密文与明文条数）', S_('无参数'), () => CR.cryptoStatus(db, { home: HOME })],
  ['tai_crypt_migrate', '把遗留明文凭据全部加密（幂等）', S_('无参数'), () => CR.migratePlaintext(db, { home: HOME })],


  ['tai_cred_reveal', '取凭据明文（写审计事件）', S_('凭据', { id: str('凭据 id') }, ['id']),
    ({ id }) => S.revealCredential(db, id)],
  ['tai_cred_tested', '记录"某凭据能否登某资产"的结果', S_('记录',
    { credential_id: str('凭据 id'), asset_id: str('资产 id'), ok: bool('是否成功'), note: str('备注') }, ['credential_id', 'asset_id']),
    (a) => S.testCredential(db, a)],
  ['tai_cred_matrix', '凭据可达性矩阵（✓可登 / ✗失败 / ·未测）', S_('矩阵', { engagement: str('作业名') }),
    ({ engagement }) => S.credMatrix(db, { engagement: engagement || 'default' })],

  ['tai_evidence_get', '取回证据内容并校验 sha256', S_('证据', { id: str('证据 id') }, ['id']),
    ({ id }) => { const r = S.readEvidence(db, id); return { id: r.id, from: r.from, integrity: r.integrity, bytes: r.bytes, sha256: r.sha256, found: Boolean(r.buf) }; }],

  ['tai_snap_take', '给当前资产面拍快照（用于两次 recon 之间对比）', S_('快照', { engagement: str('作业名'), name: str('名称') }),
    ({ engagement, name }) => S.takeSnapshot(db, { engagement: engagement || 'default', name: name || '' })],
  ['tai_snap_list', '列出快照', S_('列表', { engagement: str('作业名') }),
    ({ engagement }) => S.listSnapshots(db, { engagement: engagement || 'default' })],
  ['tai_snap_diff', '对比两次快照：新增 / 消失 / 变化', S_('对比', { a: str('旧快照 id'), b: str('新快照 id') }, ['a', 'b']),
    ({ a, b }) => S.diffSnapshots(db, a, b)],

  ['tai_flow_run', '跑一条作业流（DAG：依赖/重试/失败阻断），状态落库可续跑', S_('运行',
    { spec_path: str('flow JSON 路径'), engagement: str('作业名') }, ['spec_path']),
    async ({ spec_path, engagement }) => {
      const spec = FL.loadFlowSpec(spec_path);
      const runId = FL.createRun(db, spec, { engagement: engagement || null });
      return FL.executeRun(db, runId, { home: HOME });
    }],
  ['tai_flow_show', '看一条流的每步状态', S_('查看', { run_id: str('run id') }, ['run_id']),
    ({ run_id }) => FL.getRun(db, run_id)],
  ['tai_flow_list', '列出作业流', S_('无参数'), () => FL.listRuns(db)],

  ['tai_install_plan', '装机器清单：可一键装 / 需手动 / 当前平台不支持', S_('无参数'), () => IN.plan(HOME)],
  ['tai_install_fetch', '下载并安装某个工具（需 --sha256 或显式 TOFU）', S_('安装',
    { id: str('工具 id，如 ffuf / nuclei / chisel'), sha256: str('期望的 sha256'), trust_first_use: bool('首次信任并记录哈希') }, ['id']),
    async ({ id, sha256, trust_first_use }) => IN.install(db, id, { home: HOME, expected: sha256 || '', trustFirstUse: Boolean(trust_first_use) })],

  ['tai_skill_list', '列出我的技能库（8 篇已补齐的方法论）', S_('无参数'), () => SK.listSkills()],
  ['tai_skill_read', '读一篇技能全文（含前置条件与具体命令）', S_('技能', { name: str('技能名，如 fofa-recon / suo5-tunnel') }, ['name']),
    ({ name }) => { const s = SK.readSkill(name); return { name: s.name, category: s.category, requires: s.requires, env: s.env, body: s.body }; }],
  ['tai_skill_check', '技能可用性体检：依赖的二进制/环境变量在不在这里', S_('体检', { name: str('技能名；不填则全库体检') }),
    ({ name }) => name ? SK.checkSkill(name) : SK.checkAll()],
];

const TOOL_MAP = new Map(TOOLS.map(([name, desc, schema, fn]) => [name, { desc, schema, fn }]));

function reply(id, result) {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');
}
function replyErr(id, code, message) {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }) + '\n');
}

async function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    return reply(id, {
      protocolVersion: params?.protocolVersion || '2024-11-05',
      capabilities: { tools: {} },
      serverInfo: { name: 'tai-kit', version: '1.0.0' },
      instructions: 'TokenAi 作业台：资产/漏洞/凭据/据点/攻击链/POC/证据台账 + 角色提示词 + 技能体检 + 报告 + 长期作业 + 会话接线板。',
    });
  }
  if (method === 'notifications/initialized' || method === 'initialized') return;
  if (method === 'tools/list') {
    return reply(id, {
      tools: TOOLS.map(([name, desc, schema]) => ({ name, description: desc, inputSchema: schema })),
    });
  }
  if (method === 'tools/call') {
    const t = TOOL_MAP.get(params?.name);
    if (!t) return replyErr(id, -32601, 'unknown tool: ' + params?.name);
    try {
      const out = await t.fn(params.arguments || {});
      const textOut = typeof out === 'string' ? out : JSON.stringify(out, null, 2);
      return reply(id, { content: [{ type: 'text', text: textOut }] });
    } catch (e) {
      return reply(id, { content: [{ type: 'text', text: 'ERROR: ' + (e.message || e) }], isError: true });
    }
  }
  if (method === 'ping') return reply(id, {});
  if (id !== undefined) return replyErr(id, -32601, 'unknown method: ' + method);
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', async (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    try { await handle(JSON.parse(line)); } catch (e) { /* 坏行忽略，不崩 */ }
  }
});
process.stdin.on('end', () => process.exit(0));
