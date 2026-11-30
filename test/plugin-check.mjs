// 插件加载自测：用 mock 的 cordis ctx 验证 apply() 真的把工具注册上了。
// 不需要真实 DSH 运行时，但走的是插件入口的真实代码路径。
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const HOME = path.join(os.tmpdir(), 'm66-plugin-' + Date.now());
fs.mkdirSync(HOME, { recursive: true });
process.env.TAI_HOME = HOME;

const mod = await import(new URL('../lib/index.js', import.meta.url).href);

let pass = 0, fail = 0;
const ok = (n, c, x = '') => { c ? (pass++, console.log('  ✓ ' + n)) : (fail++, console.log('  ✗ ' + n + (x ? '  → ' + x : ''))); };

console.log('\n[dsh-money066] 插件加载自测\n');

ok('导出 name = dsh-money066', mod.name === 'dsh-money066', mod.name);
ok('导出 inject 含 tools', Array.isArray(mod.inject) && mod.inject.includes('tools'), JSON.stringify(mod.inject));
ok('导出 apply 函数', typeof mod.apply === 'function');

const registered = [];
const warns = [];
const ctx = {
  logger: { info: () => {}, warn: (m) => warns.push(m) },
  get: (k) => (k === 'loader' ? { import: async () => ({ defineTool: (d) => d }) } : undefined),
  inject: (deps, cb) => {
    weInjected.push(deps.join(','));
    cb({ tools: { register: (t) => registered.push(t) } });
    return Promise.resolve();
  },
};
const weInjected = [];

await mod.apply(ctx);

ok('apply() 成功返回（未抛错）', true);
ok('只注入 tools 服务', weInjected.length === 1 && weInjected[0] === 'tools', JSON.stringify(weInjected));
ok('注册了 40+ 个工具', registered.length >= 40, '实际 ' + registered.length);
ok('没有注册失败', warns.length === 0, warns.join(' | ').slice(0, 300));

const names = registered.map((t) => t.name);
ok('工具名唯一', new Set(names).size === names.length);
ok('全部带 m66_ 前缀', names.every((n) => n.startsWith('m66_')));
ok('全部有 description', registered.every((t) => typeof t.description === 'string' && t.description.length > 5));
ok('全部有 parameters 对象', registered.every((t) => t.parameters && typeof t.parameters === 'object'));
ok('全部有 execute 函数', registered.every((t) => typeof t.execute === 'function'));
ok('全部有 output.render', registered.every((t) => t.output && typeof t.output.render === 'function'));

// 真调几个工具，验证 execute 走通（不是只有形状）
const byName = new Map(registered.map((t) => [t.name, t]));
const call = async (n, args) => (await byName.get(n).execute(args)).result;


const sc = await call('m66_scope_check', { target: 'www.baidu.cn' });
ok('m66_scope_check 默认红队模式放行', sc.action === 'allow' && sc.mode === 'red', JSON.stringify(sc));
await call('m66_scope_mode', { mode: 'range' });
const sc2 = await call('m66_scope_check', { target: 'www.baidu.cn' });
ok('m66_scope_mode 切靶场模式后仍放行', sc2.action === 'allow' && sc2.mode === 'range', JSON.stringify(sc2));
await call('m66_scope_mode', { mode: 'whitelist' });
const sc3 = await call('m66_scope_check', { target: 'www.baidu.cn' });
ok('切白名单模式后公网被拒', sc3.action === 'block', JSON.stringify(sc3));
await call('m66_scope_mode', { mode: 'red' });

const a1 = await call('m66_asset_add', { kind: 'ip', value: '10.0.0.5' });
ok('m66_asset_add 入库', Boolean(a1.id) && a1.c_segment === '10.0.0.0/24', JSON.stringify(a1));

const a2 = await call('m66_asset_add', { kind: 'service', value: '10.0.0.5', port: 8080, product: 'nginx' });
await call('m66_asset_link', { from_id: a1.id, to_id: a2.id, relation: 'hosts' });
const g = await call('m66_asset_graph', { from: a1.id });
ok('m66_asset_graph 连通', g.nodes.length === 2 && g.edges.length === 1, JSON.stringify(g).slice(0, 200));

const c1 = await call('m66_cred_add', { username: 'admin', secret: 'P@ssw0rd!' });
ok('m66_cred_add 返回脱敏', c1.secret === 'P@***', c1.secret);
const rev = await call('m66_cred_reveal', { id: c1.id });
ok('m66_cred_reveal 取回明文', rev.secret === 'P@ssw0rd!', rev.secret);

const snA = await call('m66_snap_take', { name: 'A' });
await call('m66_asset_add', { kind: 'ip', value: '10.0.0.99' });
const snB = await call('m66_snap_take', { name: 'B' });
const df = await call('m66_snap_diff', { a: snA.id, b: snB.id });
ok('m66_snap_diff 报出新增', df.summary.added === 1, JSON.stringify(df.summary));

const pf = await call('m66_preflight', {});
ok('m66_preflight 返回缺口清单', Array.isArray(pf.gaps));

const sk = await call('m66_skill_list', {});
ok('m66_skill_list 有 8 篇', sk.length === 8, String(sk.length));

const rep = await call('m66_report', {});
ok('m66_report 出 markdown 且不含明文口令', rep.markdown.includes('# 作业报告') && !rep.markdown.includes('P@ssw0rd!'));

const flow = path.join(HOME, 'f.json');
fs.writeFileSync(flow, JSON.stringify({ name: 'p', steps: [{ id: 'x', run: 'node -e "console.log(1)"' }] }));
const fr = await call('m66_flow_run', { spec_path: flow });
ok('m66_flow_run 跑完一条流', fr.status === 'done' && fr.done === 1, JSON.stringify(fr));

console.log(`\n结果：${pass} 通过 / ${fail} 失败\n`);
if (fail) process.exitCode = 1;
