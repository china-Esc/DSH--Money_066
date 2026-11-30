// MCP 协议冒烟：真实走 stdio JSON-RPC，验证 tools/list 与 tools/call
import { spawn } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';

const ROOT = path.resolve(import.meta.dirname, '..');
const HOME = path.join(os.tmpdir(), 'tai-mcp-' + Date.now());
fs.mkdirSync(HOME, { recursive: true });

const srv = spawn(process.execPath, [path.join(ROOT, 'mcp', 'server.mjs')], {
  env: { ...process.env, TAI_HOME: HOME }, stdio: ['pipe', 'pipe', 'inherit'],
});

let idc = 0;
const pending = new Map();
let buf = '';
srv.stdout.setEncoding('utf8');
srv.stdout.on('data', (c) => {
  buf += c;
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    const r = pending.get(msg.id);
    if (r) { pending.delete(msg.id); r(msg); }
  }
});

const call = (method, params) => new Promise((resolve) => {
  const id = ++idc;
  pending.set(id, resolve);
  srv.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
});

let pass = 0, fail = 0;
const ok = (n, c, x = '') => { c ? (pass++, console.log('  ✓ ' + n)) : (fail++, console.log('  ✗ ' + n + (x ? '  → ' + x : ''))); };

console.log('\n[ai-kit] MCP 协议自测\n');

const init = await call('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'smoke', version: '1' } });
ok('initialize 返回 serverInfo', init.result?.serverInfo?.name === 'tai-kit', JSON.stringify(init).slice(0, 200));

const list = await call('tools/list', {});
const names = list.result.tools.map((t) => t.name);
ok('tools/list 返回工具集', names.length >= 25, `${names.length} 个`);
ok('关键工具齐全', ['tai_asset_add', 'tai_asset_graph', 'tai_asset_timeline', 'tai_role_view', 'tai_preflight', 'tai_report', 'tai_job_enqueue', 'tai_evidence_add_note', 'tai_skill_list', 'tai_skill_read', 'tai_skill_check', 'tai_crypt_status', 'tai_scope_check', 'tai_snap_diff', 'tai_cred_matrix', 'tai_flow_run', 'tai_install_plan']
  .every((n) => names.includes(n)), names.join(','));
ok('每个工具都有 inputSchema', list.result.tools.every((t) => t.inputSchema && t.inputSchema.type === 'object'));

const eng = await call('tools/call', { name: 'tai_eng_new', arguments: { name: 'mcp-demo', scope: '本机' } });
ok('tai_eng_new 可用', JSON.parse(eng.result.content[0].text).name === 'mcp-demo');


const a1 = JSON.parse((await call('tools/call', { name: 'tai_asset_add', arguments: { kind: 'domain', value: 'app.example.com' } })).result.content[0].text);
const a2 = JSON.parse((await call('tools/call', { name: 'tai_asset_add', arguments: { kind: 'ip', value: '10.1.2.3' } })).result.content[0].text);
ok('tai_asset_add 可用', a1.id && a2.c_segment === '10.1.2.0/24');

await call('tools/call', { name: 'tai_asset_link', arguments: { from_id: a1.id, to_id: a2.id, relation: 'resolves' } });
const g = JSON.parse((await call('tools/call', { name: 'tai_asset_graph', arguments: { from: a1.id } })).result.content[0].text);
ok('tai_asset_graph 连通', g.nodes.length === 2 && g.edges.length === 1);

const ch = JSON.parse((await call('tools/call', { name: 'tai_chain_new', arguments: { name: 'mcp链' } })).result.content[0].text);
await call('tools/call', { name: 'tai_chain_step', arguments: { chain_id: ch.id, stage: 'internet', action: '打点', command: 'curl http://app.example.com' } });
const cf = JSON.parse((await call('tools/call', { name: 'tai_chain_get', arguments: { chain_id: ch.id } })).result.content[0].text);
ok('tai_chain_get 判 complete', cf.complete === true);

const rv = JSON.parse((await call('tools/call', { name: 'tai_role_view', arguments: { role: 'exploit' } })).result.content[0].text);
ok('tai_role_view 返回提示词', rv.prompt.length > 50 && rv.role === 'exploit');

const pf = JSON.parse((await call('tools/call', { name: 'tai_preflight', arguments: {} })).result.content[0].text);
ok('tai_preflight 可用', Array.isArray(pf.gaps));

const rep = JSON.parse((await call('tools/call', { name: 'tai_report', arguments: { engagement: 'mcp-demo' } })).result.content[0].text);
ok('tai_report 出报告', rep.markdown.includes('# 作业报告：mcp-demo'));

const ev = JSON.parse((await call('tools/call', { name: 'tai_evidence_add_note', arguments: { body: 'HTTP/1.1 200 OK', note: '响应' } })).result.content[0].text);
ok('tai_evidence_add_note 算 sha256', ev.sha256.length === 64);

const sl = JSON.parse((await call('tools/call', { name: 'tai_skill_list', arguments: {} })).result.content[0].text);
ok('tai_skill_list 可用', sl.length === 8);
const sr = JSON.parse((await call('tools/call', { name: 'tai_skill_read', arguments: { name: 'suo5-tunnel' } })).result.content[0].text);
ok('tai_skill_read 返回正文', sr.body.includes('SOCKS5'));


const sc1 = JSON.parse((await call('tools/call', { name: 'tai_scope_check', arguments: { target: 'www.baidu.cn' } })).result.content[0].text);
ok('tai_scope_check 默认红队模式放行', sc1.action === 'allow' && sc1.mode === 'red', JSON.stringify(sc1));
await call('tools/call', { name: 'tai_scope_mode', arguments: { mode: 'range' } });
const sc2 = JSON.parse((await call('tools/call', { name: 'tai_scope_check', arguments: { target: 'www.baidu.cn' } })).result.content[0].text);
ok('切靶场模式后仍放行', sc2.action === 'allow' && sc2.mode === 'range', JSON.stringify(sc2));
await call('tools/call', { name: 'tai_scope_mode', arguments: { mode: 'whitelist' } });
const sc3 = JSON.parse((await call('tools/call', { name: 'tai_scope_check', arguments: { target: 'www.baidu.cn' } })).result.content[0].text);
ok('切白名单模式后公网被拒', sc3.action === 'block', JSON.stringify(sc3));
await call('tools/call', { name: 'tai_scope_mode', arguments: { mode: 'red' } });

const cs = JSON.parse((await call('tools/call', { name: 'tai_crypt_status', arguments: {} })).result.content[0].text);
ok('tai_crypt_status 报密文条数', typeof cs.sealed === 'number' && typeof cs.source === 'string', JSON.stringify(cs));

const sn = JSON.parse((await call('tools/call', { name: 'tai_snap_take', arguments: { name: 'mcp-A' } })).result.content[0].text);
ok('tai_snap_take 生成快照', Boolean(sn.id) && sn.count >= 1);

await call('tools/call', { name: 'tai_asset_add', arguments: { kind: 'ip', value: '10.5.5.5' } });
const sn2 = JSON.parse((await call('tools/call', { name: 'tai_snap_take', arguments: { name: 'mcp-B' } })).result.content[0].text);
const df = JSON.parse((await call('tools/call', { name: 'tai_snap_diff', arguments: { a: sn.id, b: sn2.id } })).result.content[0].text);
ok('tai_snap_diff 报出新增', df.summary.added === 1, JSON.stringify(df.summary));

const mx = JSON.parse((await call('tools/call', { name: 'tai_cred_matrix', arguments: {} })).result.content[0].text);
ok('tai_cred_matrix 返回行与列', Array.isArray(mx.rows) && Array.isArray(mx.assets));

const ip2 = JSON.parse((await call('tools/call', { name: 'tai_install_plan', arguments: {} })).result.content[0].text);
ok('tai_install_plan 给可装/手动/不支持', ip2.installable.length > 0 && Array.isArray(ip2.unsupported));

const flowFile = path.join(HOME, 'mcp-flow.json');
fs.writeFileSync(flowFile, JSON.stringify({ name: 'mcp-flow', steps: [{ id: 's1', run: 'node -e "console.log(9)"' }] }));
const fl = JSON.parse((await call('tools/call', { name: 'tai_flow_run', arguments: { spec_path: flowFile } })).result.content[0].text);
ok('tai_flow_run 跑完一条流', fl.status === 'done' && fl.done === 1, JSON.stringify(fl));

const bad = await call('tools/call', { name: 'tai_nope', arguments: {} });
ok('未知工具报错不崩', Array.isArray(bad.result?.content) || bad.error);

const badArgs = await call('tools/call', { name: 'tai_role_view', arguments: { role: 'nonsense' } });
ok('非法参数返回 isError 而不崩', badArgs.result?.isError === true, JSON.stringify(badArgs).slice(0, 160));

srv.kill();
console.log(`\n结果：${pass} 通过 / ${fail} 失败\n`);
if (fail) process.exitCode = 1;
