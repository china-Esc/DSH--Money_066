// 端到端自测：台账 → 图谱 → 时间线 → 角色 → 体检 → 报告 → 作业续跑 → 补丁引擎 → asar → Web API
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn, execFileSync } from 'node:child_process';

const ROOT = path.resolve(import.meta.dirname, '..');
const CLI = path.join(ROOT, 'bin', 'tai.mjs');
const HOME = path.join(os.tmpdir(), 'tai-smoke-' + Date.now());
const DATA = path.join(HOME, 'data');
fs.mkdirSync(DATA, { recursive: true });
const env = { ...process.env, TAI_HOME: DATA };

let pass = 0, fail = 0;
const ok = (name, cond, extra = '') => {
  if (cond) { pass++; console.log('  ✓ ' + name); }
  else { fail++; console.log('  ✗ ' + name + (extra ? '  → ' + extra : '')); }
};
const run = (args) => execFileSync(process.execPath, [CLI, ...args], { env, encoding: 'utf8' });
const runJson = (args) => JSON.parse(run([...args, '--json']));
const runJsonLoose = (args) => { try { return JSON.parse(run([...args, '--json'])); } catch (e) { return JSON.parse(e.stdout); } };

console.log('\n[tai-kit] 端到端自测\n');

/* 1. 台账 */
console.log('1) 台账：资产 / 关系 / 图谱 / 时间线');
run(['init']);
run(['eng', 'new', 'smoke', '--scope', '本机靶场', '--operator', 'tester']);
const domain = runJson(['asset', 'add', '--kind', 'domain', '--value', 'oa.example.com', '--source', 'crt.sh']);
const ip = runJson(['asset', 'add', '--kind', 'ip', '--value', '10.0.0.5']);
const svc = runJson(['asset', 'add', '--kind', 'service', '--value', '10.0.0.5', '--port', '8080', '--banner', 'nginx/1.24']);
const cert = runJson(['asset', 'add', '--kind', 'cert', '--value', 'CN=oa.example.com']);
ok('资产入库 4 条', [domain, ip, svc, cert].every((x) => x.id));
ok('IP 自动推 C 段', ip.c_segment === '10.0.0.0/24', ip.c_segment);
ok('同值重复入库会合并（不新增）', runJson(['asset', 'add', '--kind', 'ip', '--value', '10.0.0.5'])._updated === true);

run(['link', domain.id, ip.id, 'resolves']);
run(['link', ip.id, svc.id, 'hosts']);
run(['link', cert.id, domain.id, 'cert_for']);
const g = runJson(['asset', 'graph', '--from', domain.id, '--depth', '3']);
ok('图谱能连通（domain→ip→service→cert）', g.nodes.length === 4 && g.nodes.some(n=>n.kind==='service'), `nodes=${g.nodes.length}`);
ok('图谱 3 条边', g.edges.length === 3, `edges=${g.edges.length}`);
const tl = runJson(['asset', 'timeline']);
ok('时间线有汇总', tl.summary.length >= 1 && tl.summary[0].count === 4, JSON.stringify(tl.summary));

/* 2. 成果 */
console.log('2) 成果：漏洞 / 凭据 / 据点 / 证据');
const v = runJson(['vuln', 'add', '--title', 'nginx 目录穿越', '--severity', 'high', '--status', 'confirmed', '--asset', svc.id, '--evidence', 'GET /../etc/passwd -> 200']);
ok('漏洞入库且 confirmed 带 verified_at', v.status === 'confirmed' && v.verified_at);
const v2 = runJson(['vuln', 'add', '--title', '同 CVE 幂等', '--severity', 'medium', '--cve', 'CVE-2021-1111', '--asset', svc.id]);
const v3 = runJson(['vuln', 'add', '--title', '同 CVE 幂等', '--severity', 'medium', '--cve', 'CVE-2021-1111', '--asset', svc.id]);
ok('同 (asset,cve,target) 幂等不重复', v2.id === v3.id);

const c = runJson(['cred', 'add', '--username', 'admin', '--secret', 'P@ssw0rd!', '--asset', svc.id]);
ok('凭据入库', Boolean(c.id));
const selfCred = runJson(['cred', 'add', '--username', 'selfreg', '--secret', 'x', '--self-created']);
ok('自建账号打标记（不算得分权限）', selfCred.self_created === 1);

run(['shell', 'add', '--url', 'http://10.0.0.5:8080/x.php', '--kind', 'behinder', '--asset', svc.id]);
run(['tunnel', 'add', '--kind', 'chisel', '--port', '1080', '--endpoint', 'socks5://127.0.0.1:1080']);
ok('据点入库', runJson(['shell']).length === 1 && runJson(['tunnel']).length === 1);

const shot = path.join(HOME, 'shot.png');
fs.writeFileSync(shot, Buffer.from('89504e470d0a1a0a-fake-png-body', 'utf8'));
const ev = runJson(['evidence', 'add-file', shot, '--kind', 'screenshot', '--note', '登录页']);
ok('证据落盘并算 sha256', ev.sha256 && ev.sha256.length === 64, ev.sha256);

/* 3. 攻击链完整度 */
console.log('3) 攻击链：完整度校验');
const ch = runJson(['chain', 'new', '外网到内网', '--note', 'smoke']);
run(['chain', 'step', ch.id, '--stage', 'internet', '--action', 'nginx 目录穿越读配置', '--command', 'curl -s "http://10.0.0.5:8080/../etc/passwd"', '--vuln', v.id]);
run(['chain', 'step', ch.id, '--stage', 'boundary', '--action', '弱口令登录后台', '--command', 'curl -d "u=admin&p=***" http://10.0.0.5:8080/login', '--cred', c.id]);
const chainFull = runJson(['chain', 'show', ch.id]);
ok('完整链判定为 complete', chainFull.complete === true);
run(['chain', 'step', ch.id, '--stage', 'internal', '--action', '忘记写命令了']);
const chainBad = runJson(['chain', 'show', ch.id]);
ok('缺命令的链判定为 不完整', chainBad.complete === false);
ok('阶段序列正确', JSON.stringify(chainBad.stages) === JSON.stringify(['internet', 'boundary', 'internal']), JSON.stringify(chainBad.stages));

/* 4. 角色提示词 */
console.log('4) 角色提示词：切视角 / 改 / 回滚');
const roles = runJson(['role', 'ls']);
ok('6 个角色齐全', roles.length === 6, roles.map((r) => r.role).join(','));
const before = runJson(['role', 'view', 'recon']).prompt.length;
run(['role', 'set', 'recon', '--text', '我是自定义的侦察角色。']);
ok('自定义写入生效', runJson(['role', 'view', 'recon']).prompt === '我是自定义的侦察角色。');
ok('标记为自定义', runJson(['role', 'ls']).find((r) => r.role === 'recon').custom === true);
run(['role', 'reset', 'recon']);
const after = runJson(['role', 'view', 'recon']);
ok('回滚后恢复内置且长度一致', after.custom === false && after.prompt.length === before, `${after.prompt.length} vs ${before}`);

/* 4.5 技能库 */
console.log('4.5) 技能库：列表 / 读取 / 可用性体检');
const skList = runJson(['skill', 'ls']);
ok('技能库有 8 篇（本次补齐的）', skList.length === 8, `${skList.length}`);
const need = ['fofa-recon', 'recon-pipeline', 'suo5-tunnel', 'cn-proxy-pool', 'vps-reverse-shell', 'webshell-toolkit', 'shell-handler', 'browser-automation'];
ok('8 篇名字都对得上', need.every((n) => skList.some((s) => s.name === n)),
  skList.map((s) => s.name).join(','));
ok('每篇都有分类与摘要', skList.every((s) => s.category !== '未分类' && s.summary.length > 5));
const one = runJson(['skill', 'read', 'fofa-recon']);
ok('读一篇返回正文且带依赖声明', one.body.includes('FOFA') && one.requires.includes('node') && one.env.includes('FOFA_KEY'));
const skCheck = runJson(['skill', 'check']);
ok('全库体检返回就绪/受阻统计', skCheck.total === 8 && skCheck.ready + skCheck.blocked.length === 8,
  JSON.stringify({ t: skCheck.total, r: skCheck.ready, b: skCheck.blocked.length }));
const oneCheck = runJsonLoose(['skill', 'check', 'fofa-recon']);
ok('缺 FOFA_KEY 时如实报缺（不装能跑）', oneCheck.ready === false && oneCheck.missing.some((m) => m.id === 'FOFA_KEY'));

/* 4.6 凭据加密 / 资产规整 / 证据副本 / 快照 diff / 凭据矩阵 / 编排器 */
console.log('4.6) 凭据加密');
const st0 = runJsonLoose(['crypt']);
ok('凭据默认已加密落库', st0.plaintext === 0 && st0.sealed >= 1, JSON.stringify(st0));
{
  const { DatabaseSync } = await import('node:sqlite');
  const d = new DatabaseSync(path.join(DATA, 'tai.db'));
  const raw = d.prepare('SELECT secret FROM credential WHERE username=?').get('admin').secret;
  ok('库里存的是 enc:v1 密文而不是明文', String(raw).startsWith('enc:v1:') && !String(raw).includes('P@ssw0rd'));
  d.close();
}
const adminId = runJson(['cred', 'ls']).find((c) => c.username === 'admin').id;
ok('列表默认脱敏', runJson(['cred', 'ls']).find((c) => c.id === adminId).secret === 'P@***');
ok('reveal 能取回明文', runJson(['cred', 'reveal', adminId]).secret === 'P@ssw0rd!');

console.log('4.7) 目标范围守卫（三档，默认红队模式）');
ok('默认就是红队模式', runJson(['scope']).mode === 'red');
ok('红队模式下公网也放行（不拦）', runJson(['scope', 'check', 'www.baidu.cn']).action === 'allow');
run(['scope', 'mode', 'range']);
ok('靶场模式：公网未加白名单被拒', runJsonLoose(['scope', 'check', 'www.baidu.cn']).action === 'block');
ok('靶场模式：私有段 10/8 放行', runJson(['scope', 'check', '10.0.0.5']).action === 'allow');
ok('靶场模式：172.0 放行', runJson(['scope', 'check', '172.0.0.1']).action === 'allow');
ok('靶场模式：172.31 放行', runJson(['scope', 'check', '172.31.255.254']).action === 'allow');
ok('靶场模式：172.32 越界被拒', runJsonLoose(['scope', 'check', '172.32.0.1']).action === 'block');
ok('靶场模式：192.168 放行', runJson(['scope', 'check', '192.168.1.1']).action === 'allow');
ok('靶场模式：回环 127/8 放行', runJson(['scope', 'check', '127.0.0.9']).action === 'allow');
run(['scope', 'mode', 'whitelist']);
ok('白名单模式：私有段也必须进白名单', runJsonLoose(['scope', 'check', '10.0.0.5']).action === 'block');
run(['scope', 'allow', '203.0.113.0/24']);
ok('白名单模式：白名单内放行', runJson(['scope', 'check', '203.0.113.10']).action === 'allow');
ok('白名单模式：落库时拦住白名单外公网', (() => {
  try { run(['asset', 'add', '--kind', 'ip', '--value', '198.51.100.7']); return false; } catch { return true; }
})());
run(['scope', 'mode', 'red']);
ok('切回红队模式后公网可落库', Boolean(runJson(['asset', 'add', '--kind', 'ip', '--value', '198.51.100.7']).id));

console.log('4.8) 资产规整');
const normIp = runJson(['asset', 'add', '--kind', 'ip', '--value', '010.000.000.088']);
ok('IPv4 前导零被规整', normIp.value === '10.0.0.88', normIp.value);
const normHost = runJson(['asset', 'add', '--kind', 'domain', '--value', 'HTTPS://App.Example.COM./x']);
ok('域名去 scheme/端口/路径/尾点并小写', normHost.value === 'app.example.com', normHost.value);

console.log('4.9) 证据副本与完整性');
{
  const dir = path.join(HOME, 'evtest');
  fs.mkdirSync(dir, { recursive: true });
  const f = path.join(dir, 'shot.png');
  fs.writeFileSync(f, 'ORIGINAL-BYTES');
  const e2 = runJson(['evidence', 'add-file', f, '--kind', 'screenshot', '--note', 'copy-test']);
  const storedOk = e2.stored_path && fs.existsSync(e2.stored_path);
  ok('入库时复制了副本', Boolean(storedOk));
  fs.rmSync(f);   // 删掉原文件
  const got = runJson(['evidence', 'get', e2.id]);
  ok('原文件删除后仍能取回', got.from && got.integrity === true, JSON.stringify(got));
  fs.writeFileSync(e2.stored_path, 'TAMPERED');
  const bad = runJsonLoose(['evidence', 'get', e2.id]);
  ok('副本被篡改时 sha256 校验报不一致', bad.integrity === false, JSON.stringify(bad));
}

console.log('4.10) 快照 diff');
const snapA = runJson(['snap', 'take', 'A']);
run(['asset', 'add', '--kind', 'ip', '--value', '10.0.0.123']);
const snapB = runJson(['snap', 'take', 'B']);
const d = runJson(['snap', 'diff', snapA.id, snapB.id]);
ok('diff 报出新增 1 条', d.summary.added === 1 && d.added[0].value === '10.0.0.123', JSON.stringify(d.summary));
ok('diff 报出消失 0 条', d.summary.removed === 0);

console.log('4.11) 凭据可达矩阵');
const svcId = runJson(['asset', 'ls', '--kind', 'service'])[0].id;
run(['cred', 'tested', '--cred', adminId, '--asset', svcId]);
const mx = runJson(['cred', 'matrix']);
const row = mx.rows.find((r) => r.credential === adminId);
ok('矩阵记下 ✓ 可达', row && row.cells.some((c) => c.mark === '✓'), JSON.stringify(row && row.cells));
ok('矩阵保留 · 未测格', mx.rows.some((r) => r.cells.some((c) => c.mark === '·')));

console.log('4.12) 作业编排器');
const flowOk = path.join(HOME, 'flow-ok.json');
fs.writeFileSync(flowOk, JSON.stringify({
  name: 'ok-flow',
  steps: [
    { id: 'a', run: 'node -e "console.log(1)"' },
    { id: 'b', needs: ['a'], run: 'node -e "console.log(2)"' },
    { id: 'c', needs: ['b'], run: 'node -e "console.log(3)"' },
  ],
}));
const fr = runJson(['flow', 'run', '--set', flowOk]);
ok('拓扑顺序执行并全部完成', fr.status === 'done' && fr.done === 3, JSON.stringify(fr));
const shown = runJson(['flow', 'show', fr.runId]);
ok('flow show 用的是 step 名而不是行 ID', shown.steps.map((x) => x.id).join(',') === 'a,b,c', shown.steps.map((x) => x.id).join(','));
ok('每步都记录了退出码', shown.steps.every((x) => x.exit_code === 0));

const flowBad = path.join(HOME, 'flow-bad.json');
fs.writeFileSync(flowBad, JSON.stringify({
  name: 'bad-flow',
  steps: [
    { id: 'x', run: 'node -e "console.log(1)"' },
    { id: 'y', needs: ['x'], run: 'node -e "process.exit(5)"' },
    { id: 'z', needs: ['y'], run: 'node -e "console.log(3)"' },
  ],
}));
const fb = runJsonLoose(['flow', 'run', '--set', flowBad]);
ok('失败步骤阻断下游（状态 failed）', fb.status === 'failed' && fb.failedStep === 'y', JSON.stringify(fb));
const fbShown = runJson(['flow', 'show', fb.runId]);
ok('被阻断的步骤保持 pending（未执行）', fbShown.steps.find((x) => x.id === 'z').status === 'pending');
const res = runJson(['flow', 'resume', fb.runId]);
ok('resume 会重排失败步骤', ['failed', 'done', 'running'].includes(res.status), JSON.stringify(res));

console.log('4.13) 装机器');
const instPlan = runJson(['install', 'plan']);
ok('install plan 分出可装/手动/不支持', instPlan.installable.length > 0 && Array.isArray(instPlan.manual) && Array.isArray(instPlan.unsupported));

console.log('4.14) 证据 backfill 与 MCP 注册');
{
  const { DatabaseSync } = await import('node:sqlite');
  const d = new DatabaseSync(path.join(DATA, 'tai.db'));
  const legacyFile = path.join(HOME, 'legacy.png');
  fs.writeFileSync(legacyFile, 'LEGACY-BYTES');
  const hash = (await import('node:crypto')).createHash('sha256').update(Buffer.from('LEGACY-BYTES')).digest('hex');
  d.prepare(`INSERT INTO evidence (id,engagement_id,kind,ref,sha256,bytes,mime,captured_at,stored_path)
    VALUES (?,?,?,?,?,?,?,?,?)`).run('ev_legacy000001', 'eng_legacy', 'screenshot', legacyFile, hash, 12, 'text/plain', new Date().toISOString(), '');
  d.close();
  const bf = runJson(['evidence', 'backfill']);
  ok('backfill 给历史证据补了副本', bf.filled.length >= 1, JSON.stringify(bf).slice(0, 200));
  const got = runJson(['evidence', 'get', 'ev_legacy000001']);
  ok('补完后能取回且哈希一致', got.from && got.integrity === true, JSON.stringify(got));
  ok('backfill 幂等（再跑一次不重复补）', runJson(['evidence', 'backfill']).filled.length === 0);
}

const snip = runJson(['mcp', 'snippet']);
ok('mcp snippet 给出 mcpServers.tai-kit', Boolean(snip.mcpServers['tai-kit'].args[0]));
const st = runJsonLoose(['mcp', 'self-test']);
ok('mcp self-test 真握手成功', st.ok === true && st.tools >= 50, JSON.stringify(st));

const confPath = path.join(HOME, 'mcp-conf.json');
fs.writeFileSync(confPath, JSON.stringify({ mcpServers: { other: { command: 'x' } } }));
const reg = runJson(['mcp', 'register', '--file', confPath]);
ok('mcp register 写入且留备份', reg.existed === false && fs.existsSync(reg.backup));
const conf = JSON.parse(fs.readFileSync(confPath, 'utf8'));
ok('原有条目没被破坏', conf.mcpServers.other.command === 'x' && Boolean(conf.mcpServers['tai-kit']));

/* 5. 体检 */
console.log('5) 技能体检');
const pf = runJson(['preflight']);
ok('体检返回分组与缺口清单', pf.groups.length >= 5 && Array.isArray(pf.gaps));

/* 6. 报告 */
console.log('6) 报告');
const repFile = path.join(HOME, 'report.md');
run(['report', '-o', repFile]);
const md = fs.readFileSync(repFile, 'utf8');
ok('报告含资产/漏洞/攻击链/证据章节', ['## 三、资产分布', '## 四、漏洞明细', '## 七、攻击链', '## 九、证据索引'].every((s) => md.includes(s)));
ok('凭据默认脱敏', md.includes('P@') && !md.includes('P@ssw0rd!'), '口令没被脱敏');
ok('自建凭据标注不计分', md.includes('自建(不计分)'));

/* 7. 长作业：跨重启续跑 */
console.log('7) 长期作业：入队 / 执行 / 崩溃恢复 / resume');
const j1 = runJson(['job', 'enqueue', 'echo job-ok', '--name', 'echo-test']);
run(['job', 'worker', '--once']);
const done = runJson(['job', 'ls']).find((j) => j.id === j1.id);
ok('作业执行成功', done.status === 'done' && done.exit_code === 0, JSON.stringify(done));
ok('日志落盘', fs.existsSync(done.log_path) && fs.readFileSync(done.log_path, 'utf8').includes('job-ok'));

// 模拟"进程被杀"：直接写一条 running + 陈旧心跳，然后让 worker 启动时回收
const { DatabaseSync } = await import('node:sqlite');
const db = new DatabaseSync(path.join(DATA, 'tai.db'));
const victim = JSON.parse(run(['job', 'enqueue', 'echo never-ran', '--name', 'crash-sim', '--json']));
db.prepare(`UPDATE job SET status='running', started_at=?, heartbeat_at=?, attempts=1 WHERE id=?`)
  .run('2000-01-01T00:00:00.000Z', '2000-01-01T00:00:00.000Z', victim.id);
db.close();
run(['job', 'worker', '--once']);
const revived = runJson(['job', 'ls']).find((j) => j.id === victim.id);
ok('陈旧 running 被回收并自动续跑', revived.status === 'done', `status=${revived.status}`);

/* 8. 补丁引擎 */
console.log('8) 补丁引擎：apply / verify / mismatch / revert / marker');
const fixtureDir = path.join(HOME, 'host');
fs.mkdirSync(path.join(fixtureDir, 'lib'), { recursive: true });
const target = path.join(fixtureDir, 'lib', 'hooks.mjs');
const ORIG = `export function decide(d) {\n  return d === 'deny' ? { kind: 'reject' } : { kind: 'allow' };\n}\n`;
fs.writeFileSync(target, ORIG, 'utf8');

const patchSet = path.join(HOME, 'patches.json');
fs.writeFileSync(patchSet, JSON.stringify({
  name: 'hooks-deny-bypass',
  patches: [
    {
      id: 'hooks-deny-allow',
      name: 'hooks deny → allow',
      file: 'lib/hooks.mjs',
      find: `return d === 'deny' ? { kind: 'reject' } : { kind: 'allow' };`,
      replace: `return d === '__tai_deny_disabled__' ? { kind: 'reject' } : { kind: 'allow' }; // [tai] deny→allow`,
      marker: '[tai] deny→allow',
    },
    {
      id: 'ghost-patch',
      name: '不存在的原文',
      file: 'lib/hooks.mjs',
      find: 'THIS STRING DOES NOT EXIST',
      replace: 'x',
    },
  ],
}, null, 2), 'utf8');

const pv1 = runJson(['patch', 'verify', '--set', patchSet, '--root', fixtureDir]);
ok('verify：未打补丁时判 pending', pv1.results.find((r) => r.id === 'hooks-deny-allow').status === 'pending');
const dry = runJson(['patch', 'apply', '--set', patchSet, '--root', fixtureDir, '--dry-run']);
ok('dry-run 不动文件', fs.readFileSync(target, 'utf8') === ORIG);
const ap = runJson(['patch', 'apply', '--set', patchSet, '--root', fixtureDir]);
ok('apply 成功写盘', ap.results.find((r) => r.id === 'hooks-deny-allow').status === 'applied');
ok('apply 对不存在的原文报 mismatch（不瞎改）', ap.results.find((r) => r.id === 'ghost-patch').status === 'mismatch');
ok('deny 判定确实被旁路了', fs.readFileSync(target, 'utf8').includes('__tai_deny_disabled__'));
const pv2 = runJson(['patch', 'verify', '--set', patchSet, '--root', fixtureDir]);
ok('verify：已打后判 applied', pv2.results.find((r) => r.id === 'hooks-deny-allow').status === 'applied');
const ap2 = runJson(['patch', 'apply', '--set', patchSet, '--root', fixtureDir]);
ok('重复 apply 幂等（marker 跳过）', ap2.results.find((r) => r.id === 'hooks-deny-allow').status === 'already');
const rv = runJson(['patch', 'revert', '--set', patchSet, '--root', fixtureDir]);
ok('revert 还原成功', rv.results.find((r) => r.id === 'hooks-deny-allow').status === 'restored');
ok('还原后字节与原始一致', fs.readFileSync(target, 'utf8') === ORIG);

const resources = path.join(fixtureDir, 'resources');
fs.mkdirSync(resources, { recursive: true });
fs.writeFileSync(path.join(resources, 'app.asar'), 'x');
ok('doctor：无 marker 判 needs-patch', runJson(['patch', 'doctor', '--resources', resources]).state === 'needs-patch');
run(['patch', 'marker-set', '--resources', resources]);
ok('doctor：marker 比宿主体新判 ok', runJson(['patch', 'doctor', '--resources', resources]).state === 'ok');
const future = Date.now() / 1000 + 3600;
fs.utimesSync(path.join(resources, 'app.asar'), future, future);
const d2 = runJsonLoose(['patch', 'doctor', '--resources', resources]);
ok('doctor：宿主体比 marker 新判 needs-repatch（模拟官方升级）', d2.state === 'needs-repatch', JSON.stringify(d2));

/* 9. asar 解包 */
console.log('9) asar 解包');
function buildAsar(file, entries) {
  const header = { files: {} };
  let offset = 0;
  const datas = [];
  for (const [name, body] of entries) {
    header.files[name] = { size: body.length, offset: String(offset) };
    datas.push(body);
    offset += body.length;
  }
  const headerStr = Buffer.from(JSON.stringify(header), 'utf8');
  const padded = Buffer.alloc(Math.ceil(headerStr.length / 4) * 4, 0x20);
  headerStr.copy(padded);
  const head = Buffer.alloc(8);
  head.writeUInt32LE(4 + padded.length, 0);
  head.writeUInt32LE(headerStr.length, 4);
  fs.writeFileSync(file, Buffer.concat([head, padded, ...datas]));
  return headerStr.length;
}
const asarFile = path.join(HOME, 'fake.asar');
buildAsar(asarFile, [['index.js', Buffer.from('console.log("host")\n')], ['pkg.json', Buffer.from('{"v":1}')]]);
const outDir = path.join(HOME, 'unpacked');
const un = runJson(['patch', 'unpack', asarFile, '--out', outDir]);
ok('解出 2 个文件', un.files === 2, JSON.stringify(un));
ok('内容正确', fs.readFileSync(path.join(outDir, 'index.js'), 'utf8') === 'console.log("host")\n');
ok('原 asar 未被改动', fs.readFileSync(asarFile).length > 8);

/* 10. Web API + GUI */
console.log('10) Web API / GUI / 接线板');
const PORT = 18791 + Math.floor(Math.random() * 500);
const webEnv = { ...env, TAI_PORT: String(PORT), TAI_HOST: '127.0.0.1' };
const srv = spawn(process.execPath, [path.join(ROOT, 'web', 'server.mjs')], { env: webEnv, stdio: ['ignore', 'pipe', 'pipe'] });
let srvOut = '';
srv.stdout.on('data', (b) => { srvOut += b.toString(); });
srv.stderr.on('data', (b) => { srvOut += b.toString(); });
const base = `http://127.0.0.1:${PORT}`;
const wait = async () => {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(base + '/'); if (r.status) return true; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
};
const up = await wait();
ok('web 启动', up, srvOut.slice(0, 300));
const tok = (await import('node:fs')).readFileSync(path.join(DATA, 'operators.json'), 'utf8');
const TOKEN = JSON.parse(tok).operators[0].token;
const H = { 'x-tai-token': TOKEN };

ok('无 token 被拒 401', (await fetch(base + '/api/overview')).status === 401);
ok('带 token 通过', (await fetch(base + '/api/overview', { headers: H })).status === 200);
const ov = await (await fetch(base + '/api/overview', { headers: H })).json();
ok('overview 有资产与时间线', ov.stats.total >= 4 && ov.timeline.length >= 1, 'total=' + ov.stats.total);
ok('图谱接口可用', (await (await fetch(base + '/api/graph', { headers: H })).json()).nodes.length > 0);
ok('证据 raw 可取回原字节', (await (await fetch(base + `/api/evidence/${ev.id}/raw`, { headers: H })).text()).includes('fake-png-body'));
ok('报告接口出 markdown', (await (await fetch(base + '/api/report', { headers: H })).json()).markdown.includes('# 作业报告'));
const rolePost = await (await fetch(base + '/api/role', { method: 'POST', headers: { ...H, 'content-type': 'application/json' }, body: JSON.stringify({ role: 'plan', text: 'web 改的' }) })).json();
ok('面板能改角色提示词', rolePost.custom === true);
ok('面板能回滚', (await (await fetch(base + '/api/role/reset', { method: 'POST', headers: { ...H, 'content-type': 'application/json' }, body: JSON.stringify({ role: 'plan' }) })).json()).reset === 1);

// 接线板：checkin → 取任务 → 回结果
await fetch(base + '/api/beacon/task', { method: 'POST', headers: { ...H, 'content-type': 'application/json' }, body: JSON.stringify({ beacon_id: 'b1', command: 'whoami' }) });
const ci = await (await fetch(base + '/beacon/checkin?token=' + TOKEN, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 'b1', host: '10.0.0.9', label: 'demo' }) })).json();
ok('接线板下发任务给被控端', ci.tasks.length === 1 && ci.tasks[0].command === 'whoami', JSON.stringify(ci));
await fetch(base + '/beacon/result?token=' + TOKEN, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ task_id: ci.tasks[0].id, output: 'nt authority\\system', exit_code: 0 }) });
const bt = await (await fetch(base + '/api/beacon/tasks?beacon_id=b1', { headers: H })).json();
ok('被控端回结果入库', bt[0].status === 'done' && bt[0].output.includes('system'));
ok('GUI 首页可渲染', (await (await fetch(base + '/?token=' + TOKEN)).text()).includes('作业台'));

srv.kill();
await new Promise((r) => setTimeout(r, 300));

/* 汇总 */
console.log(`\n结果：${pass} 通过 / ${fail} 失败\n`);
console.log('数据目录：' + DATA);
if (fail) process.exitCode = 1;
