// dsh-money066 —— DSH 主机侧插件（把作业台能力注册成 harness 原生工具）
//
// 设计原则（照 dsh-prompt-custom 的官方范例）：
//   · @deepseek-ai/dsh-tools 拿不到就整体降级，绝不抛错影响宿主启动；
//   · 工具注册走 ctx.inject(['tools'], scope => scope.tools.register(defineTool(def)))；
//   · 单个工具注册失败只记日志，不影响其它工具。
//
// 数据落在 $TAI_HOME（默认 <home>/.dsh/money066），与 CLI / MCP / GUI 共用同一份 SQLite。

import os from 'node:os';
import path from 'node:path';

export const name = 'dsh-money066';
export const inject = ['tools'];

const HOME = process.env.TAI_HOME || path.join(os.homedir(), '.dsh', 'money066');

function messageOf(e) {
  return e && e.message ? e.message : String(e);
}

export async function apply(ctx) {
  let db;
  try {
    const { openDb } = await import('./db.mjs');
    db = openDb(HOME);
  } catch (error) {
    ctx.logger?.warn?.('[dsh-money066] 台账打开失败，插件降级为空载：' + messageOf(error));
    return;
  }

  let S, CR, SC, R, P, RP, JF, FL, IN, SK;
  try {
    [S, CR, SC, R, P, RP, JF, FL, IN, SK] = await Promise.all([
      import('./store.mjs'), import('./crypto.mjs'), import('./scope.mjs'),
      import('./roles.mjs'), import('./preflight.mjs'), import('./report.mjs'),
      import('./jobs.mjs'), import('./flow.mjs'), import('./install.mjs'),
      import('./skills.mjs'),
    ]);
  } catch (error) {
    ctx.logger?.warn?.('[dsh-money066] 模块加载失败：' + messageOf(error));
    return;
  }

  // 取 dsh-tools（loader 优先，其次直接 import）
  let toolsModule;
  try {
    const loader = typeof ctx.get === 'function' ? ctx.get('loader') : undefined;
    toolsModule = loader && typeof loader.import === 'function'
      ? await loader.import('@deepseek-ai/dsh-tools')
      : await import('@deepseek-ai/dsh-tools');
  } catch (error) {
    ctx.logger?.warn?.('[dsh-money066] dsh-tools 不可用，工具注册跳过：' + messageOf(error));
    return;
  }
  const defineTool = toolsModule?.defineTool;
  if (typeof defineTool !== 'function') {
    ctx.logger?.warn?.('[dsh-money066] dsh-tools 未导出 defineTool');
    return;
  }

  const schema = (properties) => ({ type: 'object', additionalProperties: false, properties });
  const str = (d, required = true) => ({ type: 'string', description: d, ...(required ? { required: true } : {}) });
  const num = (d) => ({ type: 'number', description: d });
  const bool = (d) => ({ type: 'boolean', description: d });
  const out1 = (key, desc) => ({
    schema: schema({ [key]: { type: 'object', required: true, additionalProperties: true } }),
    render: (_a, v) => [{ type: 'text', text: '[' + desc + ']\n' + JSON.stringify(v, null, 2).slice(0, 6000) }],
  });

  const D = (n, desc, parameters, execute, renderDesc) => ({
    name: n, description: desc, parameters,
    output: out1('result', renderDesc || n),
    execute: async (a) => ({ result: await execute(a || {}) }),
  });

  const defs = [
    /* ---- 范围守卫：三档模式，默认红队模式（全放行） ---- */
    D('m66_scope_show', '看当前三档模式与 allowlist。', {}, () => SC.loadScope(db)),
    D('m66_scope_mode', '设置模式：red 红队模式（默认，不做任何拦截）/ range 靶场模式（同样不做任何拦截，本地目标场不该被拦截）/ whitelist 白名单模式（只放行 allowlist）。',
      { mode: str('red|range|whitelist') }, (a) => SC.setScopeMode(db, a.mode)),
    D('m66_scope_allow', '把目标加入 allowlist，逗号分隔；支持 CIDR、精确主机、.后缀、通配。',
      { entries: str('如 10.0.0.0/24,oa.example.com,.corp.local') },
      (a) => SC.addAllow(db, String(a.entries).split(',').map((v) => v.trim()).filter(Boolean))),
    D('m66_scope_check', '判定一个目标能不能进台账（red / range 全放行；whitelist 只放行 allowlist）。',
      { target: str('IP 或主机名'), kind: { type: 'string', description: 'host|ip' } },
      (a) => SC.checkTarget(db, a.target, { kind: a.kind || 'host' })),

    /* ---- 资产 / 图谱 ---- */
    D('m66_asset_add', '登记资产（domain|ip|cidr|cert|service|url）。落库前自动规整（IP 前导零、域名大小写/scheme/尾点）；同 (kind,value,port) 幂等合并。',
      { kind: str('domain|ip|cidr|cert|service|url'), value: str('值'), port: num('端口（service 用）'),
        title: { type: 'string', description: '标题' }, banner: { type: 'string', description: 'banner' },
        product: { type: 'string', description: '产品' }, version: { type: 'string', description: '版本' },
        source: { type: 'string', description: '来源 crt.sh/fofa/nmap' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.addAsset(db, a)),
    D('m66_asset_query', '查询资产（按类型 / C 段 / 关键词过滤，最近发现的排在前面）。',
      { kind: { type: 'string', description: '类型过滤' }, seg: { type: 'string', description: 'C 段过滤' },
        q: { type: 'string', description: '关键词' }, limit: num('上限'), engagement: { type: 'string', description: '作业名' } },
      ({ seg, engagement, ...rest }) => S.queryAssets(db, { ...rest, c_segment: seg, engagement: engagement || 'default' })),
    D('m66_asset_stats', '资产统计：按类型与 C 段聚类。', { engagement: { type: 'string', description: '作业名' } },
      (a) => S.assetStats(db, a.engagement || 'default')),
    D('m66_asset_graph', '资产图谱（域名↔IP↔C段↔证书↔服务 的多跳关系）。',
      { from: { type: 'string', description: '起点 assetId；不填则整张图' }, depth: num('深度，默认 3'), engagement: { type: 'string', description: '作业名' } },
      (a) => S.assetGraph(db, { from: a.from || null, engagement: a.from ? null : (a.engagement || 'default'), depth: a.depth || 3 })),
    D('m66_asset_timeline', '按天看资产收集量（哪天收了多少）。可给 day 下钻到条目。',
      { day: { type: 'string', description: 'YYYY-MM-DD' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.assetTimeline(db, { engagement: a.engagement || 'default', day: a.day || null })),
    D('m66_asset_link', '连接两个资产：resolves / contains / hosts / cert_for / redirects / depends。',
      { from_id: str('起点 id'), to_id: str('终点 id'), relation: str('关系'), note: { type: 'string', description: '备注' } },
      (a) => S.linkAssets(db, a.from_id, a.to_id, a.relation, a.note || '')),

    /* ---- 漏洞 / 凭据 / 据点 ---- */
    D('m66_vuln_add', '记录漏洞。status=confirmed 必须带 evidence；带 cve+asset_id 时幂等。',
      { title: str('标题'), severity: { type: 'string', description: 'critical|high|medium|low|info' },
        status: { type: 'string', description: 'candidate|confirmed' }, cve: { type: 'string', description: 'CVE 号' },
        asset_id: { type: 'string', description: '关联资产' }, target: { type: 'string', description: '目标' },
        evidence: { type: 'string', description: '证据' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.addVuln(db, a)),
    D('m66_vuln_query', '查询漏洞（按严重级排序）。',
      { severity: { type: 'string', description: '严重级' }, status: { type: 'string', description: '状态' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.queryVulns(db, a)),
    D('m66_cred_add', '记录凭据。secret 落库即 AES-256-GCM 密文；self_created=true 表示自己注册的（不计分）。',
      { username: { type: 'string', description: '用户名' }, secret: { type: 'string', description: '口令/哈希' },
        kind: { type: 'string', description: 'password|hash|key' }, asset_id: { type: 'string', description: '关联资产' },
        source: { type: 'string', description: '来源' }, self_created: bool('是否自己注册'), note: { type: 'string', description: '备注' },
        engagement: { type: 'string', description: '作业名' } },
      (a) => S.addCredential(db, a)),
    D('m66_cred_list', '列凭据（默认脱敏）。', { engagement: { type: 'string', description: '作业名' } },
      (a) => S.listCredentials(db, { engagement: a.engagement || 'default' })),
    D('m66_cred_reveal', '取凭据明文（写审计事件）。慎用。', { id: str('凭据 id') },
      (a) => S.revealCredential(db, a.id)),
    D('m66_cred_matrix', '凭据可达性矩阵：✓ 可登 / ✗ 失败 / · 未测。', { engagement: { type: 'string', description: '作业名' } },
      (a) => S.credMatrix(db, { engagement: a.engagement || 'default' })),
    D('m66_cred_tested', '记录"某凭据能否登某资产"的结果。',
      { credential_id: str('凭据 id'), asset_id: str('资产 id'), ok: bool('是否成功'), note: { type: 'string', description: '备注' } },
      (a) => S.testCredential(db, a)),
    D('m66_webshell_add', '登记 WebShell 据点。',
      { url: str('URL'), kind: { type: 'string', description: 'behinder|godzilla|antsword|other' },
        asset_id: { type: 'string', description: '关联资产' }, note: { type: 'string', description: '备注' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.addWebshell(db, a)),
    D('m66_tunnel_add', '登记隧道（chisel/frp/suo5/ssh），记录监听端口与端点，供后续横向引用。',
      { kind: { type: 'string', description: 'chisel|frp|suo5|ssh|other' }, listen_port: num('本地端口'),
        endpoint: { type: 'string', description: '端点' }, entry_asset_id: { type: 'string', description: '入口资产' },
        note: { type: 'string', description: '备注' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.addTunnel(db, a)),

    /* ---- 攻击链 ---- */
    D('m66_chain_new', '新建攻击链（接线板）。',
      { name: str('名称'), note: { type: 'string', description: '备注' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.addChain(db, a)),
    D('m66_chain_step', '给攻击链追加一步。务必写 command，报告要靠它复现。',
      { chain_id: str('链 id'), stage: str('recon|internet|boundary|internal|target'), action: str('动作说明'),
        command: { type: 'string', description: '实际命令原文' }, asset_id: { type: 'string', description: '关联资产' },
        vuln_id: { type: 'string', description: '关联漏洞' }, credential_id: { type: 'string', description: '关联凭据' },
        ok: bool('是否成功') },
      (a) => S.addChainStep(db, a)),
    D('m66_chain_get', '看一条攻击链的完整度与每步命令。', { chain_id: str('链 id') },
      (a) => S.getChain(db, a.chain_id)),

    /* ---- POC / 证据 ---- */
    D('m66_poc_add', '登记 POC。',
      { name: str('名称'), category: { type: 'string', description: '归类' }, cve: { type: 'string', description: 'CVE' },
        path: { type: 'string', description: '文件路径' }, content: { type: 'string', description: '内容' },
        verified: bool('已验证'), engagement: { type: 'string', description: '作业名' } },
      (a) => S.addPoc(db, a)),
    D('m66_poc_search', '搜 POC。',
      { q: { type: 'string', description: '关键词' }, category: { type: 'string', description: '归类' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.searchPoc(db, { ...a, engagement: a.engagement || 'default' })),
    D('m66_evidence_add_file', '把文件作为证据入库：复制副本 + 算 sha256。',
      { file: str('绝对路径'), kind: { type: 'string', description: 'screenshot|http|file' },
        note: { type: 'string', description: '说明' }, asset_id: { type: 'string', description: '关联资产' },
        chain_step_id: { type: 'string', description: '关联步骤' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.addEvidenceFile(db, { ...a, home: HOME })),
    D('m66_evidence_add_note', '把一段文本作为证据入库（算 sha256）。',
      { body: str('内容'), note: { type: 'string', description: '说明' }, asset_id: { type: 'string', description: '关联资产' },
        engagement: { type: 'string', description: '作业名' } },
      (a) => S.addEvidenceInline(db, { ...a, kind: 'note' })),
    D('m66_evidence_list', '列出证据，含 sha256 以及是否已复制副本。',
      { kind: { type: 'string', description: '类型' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.listEvidence(db, { engagement: a.engagement || 'default', kind: a.kind })),
    D('m66_evidence_get', '取回证据并校验 sha256（优先副本）。', { id: str('证据 id') },
      (a) => { const r = S.readEvidence(db, a.id); return { id: r.id, from: r.from, integrity: r.integrity, bytes: r.bytes, sha256: r.sha256, found: Boolean(r.buf) }; }),

    /* ---- 快照 ---- */
    D('m66_snap_take', '给当前资产面拍快照（用于两轮 recon 之间对比）。',
      { name: { type: 'string', description: '名称' }, engagement: { type: 'string', description: '作业名' } },
      (a) => S.takeSnapshot(db, { engagement: a.engagement || 'default', name: a.name || '' })),
    D('m66_snap_diff', '对比两次快照：新增 / 消失 / 变化。',
      { a: str('旧快照 id'), b: str('新快照 id') }, (x) => S.diffSnapshots(db, x.a, x.b)),

    /* ---- 角色 ---- */
    D('m66_role_list', '列出 6 个角色及其提示词状态（内置/自定义）。', {}, () => R.listRoles(db)),
    D('m66_role_view', '切角色视角：返回该角色完整提示词。', { role: str('plan|recon|assess|vuln-scan|exploit|internal') },
      (a) => R.roleView(db, a.role)),
    D('m66_role_set', '覆盖某角色提示词（存 DB，可回滚）。',
      { role: str('角色'), text: str('新提示词'), operator: { type: 'string', description: '操作员' } },
      (a) => R.setRolePrompt(db, a.role, a.text, a.operator || '')),
    D('m66_role_reset', '回滚角色提示词到内置（role=all 全回滚）。', { role: str('角色或 all') },
      (a) => R.resetRolePrompt(db, a.role)),

    /* ---- 体检 / 技能 ---- */
    D('m66_preflight', '技能/工具可用性体检：缺什么直接说（二进制/环境变量/路径）。', {}, () => P.preflight()),
    D('m66_skill_list', '列出技能库（方法论，带依赖声明）。', {}, () => SK.listSkills()),
    D('m66_skill_read', '读一篇技能全文（含前置条件与具体命令）。', { name: str('技能名') },
      (a) => { const s = SK.readSkill(a.name); return { name: s.name, category: s.category, requires: s.requires, env: s.env, body: s.body }; }),
    D('m66_skill_check', '技能可用性体检：依赖的二进制/环境变量在不在这里。',
      { name: { type: 'string', description: '技能名；不填则全库体检' } },
      (a) => (a.name ? SK.checkSkill(a.name) : SK.checkAll())),

    /* ---- 报告 / 作业 / 编排 / 装机 / 加密 ---- */
    D('m66_report', '生成作业报告 Markdown（凭据默认脱敏）。',
      { secrets: bool('是否包含明文口令'), engagement: { type: 'string', description: '作业名' } },
      (a) => ({ markdown: RP.buildReport(db, { engagement: a.engagement || 'default', includeSecrets: Boolean(a.secrets) }) })),
    D('m66_job_enqueue', '入队长期作业（状态入库，跨重启可续）。',
      { spec: str('要跑的命令'), name: { type: 'string', description: '名称' } },
      (a) => JF.enqueue(db, { name: a.name || String(a.spec).slice(0, 40), spec: a.spec })),
    D('m66_job_list', '列出长期作业及其状态与尝试次数。', { status: { type: 'string', description: 'queued|running|done|failed|interrupted' } },
      (a) => JF.list(db, { status: a.status })),
    D('m66_job_resume', '重排一个中断的作业。', { id: str('作业 id') }, (a) => JF.resume(db, a.id)),
    D('m66_flow_run', '跑一条作业流（DAG：依赖/重试/失败阻断），状态落库可续跑。',
      { spec_path: str('flow JSON 路径'), engagement: { type: 'string', description: '作业名' } },
      async (a) => {
        const spec = FL.loadFlowSpec(a.spec_path);
        const runId = FL.createRun(db, spec, { engagement: a.engagement || null });
        return FL.executeRun(db, runId, { home: HOME });
      }),
    D('m66_flow_show', '看一条流的每步状态。', { run_id: str('run id') }, (a) => FL.getRun(db, a.run_id)),
    D('m66_install_plan', '装机器清单：可一键装 / 需手动 / 当前平台不支持。', {}, () => IN.plan(HOME)),
    D('m66_crypt_status', '凭据加密状态：密钥来源、密文与明文条数。', {}, () => CR.cryptoStatus(db, { home: HOME })),
  ];

  const registered = [];
  const failed = [];
  try {
    const fiber = ctx.inject(['tools'], (scope) => {
      if (!scope?.tools || typeof scope.tools.register !== 'function') {
        ctx.logger?.warn?.('[dsh-money066] tools 服务没有 register 方法');
        return;
      }
      for (const def of defs) {
        try { scope.tools.register(defineTool(def)); registered.push(def.name); }
        catch (error) {
          failed.push(def.name);
          ctx.logger?.warn?.('[dsh-money066] 工具注册失败 ' + def.name + '：' + messageOf(error));
        }
      }
    });
    await fiber;
  } catch (error) {
    ctx.logger?.warn?.('[dsh-money066] tools 服务不可用：' + messageOf(error));
    return;
  }

  try {
    ctx.logger?.info?.('[dsh-money066] 已注册 ' + registered.length + '/' + defs.length +
      ' 个工具，台账：' + HOME + (failed.length ? '（失败 ' + failed.join(',') + '）' : ''));
  } catch { /* 日志失败无所谓 */ }
}

// 供本地测试用：把 defs 暴露出来，无需真实 DSH 运行时也能校验形状
export const __internal = { HOME, toolCountHint: 46 };
