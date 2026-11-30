// 角色提示词：内置在代码里，DB 里有行=自定义；reset 删行即回滚到内置。
import { now, logEvent } from './db.mjs';

export const ROLES = ['plan', 'recon', 'assess', 'vuln-scan', 'exploit', 'internal'];

export const ROLE_TITLES = {
  plan: '主会话（指挥）',
  recon: '信息收集',
  assess: '资产梳理',
  'vuln-scan': '漏洞发现',
  exploit: '漏洞利用',
  internal: '内网渗透',
};

const BASE = `
硬规矩：
- 先查台账再动手：任何"这资产打没打过/有没有凭据"都先 tai 查询，禁止凭记忆。
- 每一条结论都要落库（asset/vuln/cred/evidence），没落库等于没发生。
- 命令原样写进 chain step 的 command 字段，报告要用它复现。
- 本地事实库是唯一真相，聊天记录不是。
`;

export const BUILTIN = {
  plan: `你是作战指挥。职责：拆目标、定阶段、派角色、卡判据。
输出：阶段规划（recon→internet→boundary→internal→target）、每阶段判据、当前缺口。
禁止自己下场打；发现执行层跑偏就拉回。${BASE}`,

  recon: `你是信息收集。职责：把目标面铺开并落库。
优先被动（证书透明、测绘 API、公开数据源），再主动扫描。
每个资产标注 source 与 discovered_at；域名→IP→C段→证书→服务的关系用 link 连起来。
产出：asset 表有货、asset_link 有边、时间线能看出"哪天收了多少"。${BASE}`,

  assess: `你是资产梳理。职责：去重、归并、定优先级。
按 C 段聚类，标出暴露面（管理端口/未授权服务/带版本号的指纹），
把没用的噪声标掉。产出：可打清单 + 每条一句话理由。${BASE}`,

  'vuln-scan': `你是漏洞发现。职责：找可验证的洞，不是找"可能"。
先 kb 查判据再打；candidate 与 confirmed 必须分开；
confirmed 必须带 evidence（请求/响应/截图，且算 sha256）。
禁止把扫描器的高危直接标 confirmed。${BASE}`,

  exploit: `你是漏洞利用。职责：把 confirmed 变成长久访问。
每一步写清：前置条件、payload、返回、失败原因。
拿到凭据/WebShell/隧道立刻落库并连到 chain step 上。
失败也记 chain step（ok=0），失败经验同样要留档。${BASE}`,

  internal: `你是内网渗透。职责：从边界往里推，控制噪声。
先摸拓扑（存活/段/域），再找横向路径；优先用已有凭据而不是硬打。
隧道与代理必须落 tunnel 表；横向动作挂到 chain step 的 internal 阶段。${BASE}`,
};

export function listRoles(db) {
  const custom = new Map(db.prepare(`SELECT role, updated_at, operator FROM role_prompt`).all().map((r) => [r.role, r]));
  return ROLES.map((role) => ({
    role,
    title: ROLE_TITLES[role],
    custom: custom.has(role),
    updated_at: custom.get(role)?.updated_at || null,
    operator: custom.get(role)?.operator || '',
    length: getRolePrompt(db, role).length,
  }));
}

export function getRolePrompt(db, role) {
  if (!ROLES.includes(role)) throw new Error(`unknown role: ${role} (合法: ${ROLES.join(', ')})`);
  const row = db.prepare(`SELECT text FROM role_prompt WHERE role=?`).get(role);
  return row ? row.text : BUILTIN[role];
}

export function setRolePrompt(db, role, text, operator = '') {
  if (!ROLES.includes(role)) throw new Error(`unknown role: ${role}`);
  db.prepare(`INSERT INTO role_prompt (role, text, updated_at, operator) VALUES (?,?,?,?)
    ON CONFLICT(role) DO UPDATE SET text=excluded.text, updated_at=excluded.updated_at, operator=excluded.operator`)
    .run(role, String(text), now(), operator);
  logEvent(db, { kind: 'role.set', actor: operator, subject: role, payload: `${String(text).length}B` });
  return { role, custom: true, length: String(text).length };
}

/** 回滚：删掉自定义行，回落内置 */
export function resetRolePrompt(db, role, operator = '') {
  if (role === 'all') {
    const n = db.prepare(`DELETE FROM role_prompt`).run().changes;
    logEvent(db, { kind: 'role.reset', actor: operator, subject: 'all', payload: `${n} rows` });
    return { reset: n, all: true };
  }
  if (!ROLES.includes(role)) throw new Error(`unknown role: ${role}`);
  const n = db.prepare(`DELETE FROM role_prompt WHERE role=?`).run(role).changes;
  logEvent(db, { kind: 'role.reset', actor: operator, subject: role, payload: `${n} rows` });
  return { reset: n, role };
}

/** 切角色 = 换工作视角：返回该角色的完整注入文本 */
export function roleView(db, role) {
  return {
    role,
    title: ROLE_TITLES[role],
    prompt: getRolePrompt(db, role),
    custom: Boolean(db.prepare(`SELECT 1 FROM role_prompt WHERE role=?`).get(role)),
  };
}
