#!/usr/bin/env node
// tai —— 作业台 CLI。所有子命令共享同一个 SQLite 台账。
import fs from 'node:fs';
import path from 'node:path';
import { openDb, homeDir, DEFAULT_HOME, now, getMeta, setMeta } from '../lib/db.mjs';
import * as S from '../lib/store.mjs';
import * as R from '../lib/roles.mjs';
import * as P from '../lib/preflight.mjs';
import * as RP from '../lib/report.mjs';
import * as PT from '../lib/patch.mjs';
import * as JB from '../lib/jobs.mjs';
import * as SK from '../lib/skills.mjs';
import * as CR from '../lib/crypto.mjs';
import * as SC from '../lib/scope.mjs';
import * as FL from '../lib/flow.mjs';
import * as IN from '../lib/install.mjs';

const argv = process.argv.slice(2);
const flags = {};
const pos = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a.startsWith('--')) {
    const eq = a.indexOf('=');
    if (eq > 0) flags[a.slice(2, eq)] = a.slice(eq + 1);
    else {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) { flags[a.slice(2)] = next; i++; }
      else flags[a.slice(2)] = true;
    }
  } else if (a.length === 2 && a[0] === '-') {   // 短参数：-o / -h
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('-')) { flags[a[1]] = next; i++; }
    else flags[a[1]] = true;
  } else pos.push(a);
}
const cmd = pos[0] || 'help';
const sub = pos[1];
const rest = pos.slice(2);
const asJson = Boolean(flags.json);
const HOME = flags.home || undefined;

function out(obj, human) {
  if (asJson) { console.log(JSON.stringify(obj, null, 2)); return; }
  if (human !== undefined) console.log(typeof human === 'string' ? human : JSON.stringify(obj, null, 2));
  else console.log(JSON.stringify(obj, null, 2));
}

const db = openDb(HOME);
const ENG = flags.eng || getMeta(db, 'current_eng', 'default');

function engRow() { return S.ensureEngagement(db, ENG, flags.operator || ''); }

const HELP = `tai —— 作业台

台账
  tai init                                  初始化（建库）
  tai eng new <名称> [--scope 说明] [--operator 人]
  tai eng ls
  tai asset add --kind ip|domain|cidr|cert|service|url --value X [--port 8080] [--title] [--banner] [--product] [--version] [--source]
  tai asset ls [--kind] [--seg 10.0.0.0/24] [--q 关键词] [--limit 200]
  tai asset stats
  tai asset graph [--from <assetId>] [--depth 3]
  tai asset timeline [--day 2026-01-02]
  tai link <fromId> <toId> <resolves|contains|hosts|cert_for|redirects|depends>
  tai vuln add --title X [--severity high] [--status candidate|confirmed] [--cve CVE-xxxx] [--asset id] [--evidence 文本]
  tai vuln ls [--severity] [--status]
  tai cred add --username u --secret p [--kind password|hash|key] [--asset id] [--source] [--self-created]
  tai cred ls
  tai shell add --url http://.../x.php [--kind behinder|godzilla|antsword] [--asset id]
  tai tunnel add --kind chisel|frp|suo5|ssh [--port 1080] [--endpoint] [--asset id]
  tai chain new <名称> [--note]
  tai chain step <chainId> --stage recon|internet|boundary|internal|target --action 说明 [--command "原命令"] [--ok|--fail] [--vuln id] [--cred id]
  tai chain show <chainId>
  tai chain ls
  tai poc add --name X [--category] [--cve] [--path f] [--content 文本] [--verified]
  tai poc search [--q 关键词]
  tai evidence add-file <文件> [--kind screenshot|http|file] [--note] [--asset id] [--step id]
  tai evidence add-note "文本" [--asset id]
  tai evidence ls [--kind]
  tai event ls

角色
  tai role ls
  tai role view <role>              切视角（输出该角色完整提示词）
  tai role set <role> [--file 路径 | --text 文本]
  tai role reset <role>|all

技能库
  tai skill ls                     列出全部技能
  tai skill read <name>            看一篇技能全文
  tai skill check [name]           体检：依赖的二进制/环境变量在不在这里

体检 / 报告
  tai preflight [--only nmap,ffuf] [--verbose]
  tai scope                         看三档模式与 allowlist
  tai scope mode red|range|whitelist  红队模式（默认）/ 靶场模式 / 白名单模式
  tai scope allow <CIDR|host|.后缀>    加入 allowlist
  tai scope remove <条目>
  tai scope check <目标>              单点判定
  tai report [-o 报告.md] [--secrets]

长期作业
  tai job enqueue <命令> --name 名称 [--timeout ms]
  tai job ls [--status queued|running|done|failed|interrupted]
  tai job run <jobId>               同步跑一个
  tai job worker [--once]           常驻领取（重启后再起即可续跑）
  tai job resume <jobId>
  tai job log <jobId>

补丁
  tai patch verify --set 补丁集.json [--root 目录]
  tai patch apply  --set 补丁集.json [--root 目录] [--dry-run]
  tai patch revert --set 补丁集.json [--root 目录]
  tai patch doctor --resources "<安装目录>/resources"
  tai patch marker-set|marker-clear --resources <目录>
  tai patch unpack <app.asar> --out <目录> [--filter 子串]

会话接线板（配合 tai web）
  tai beacon ls
  tai beacon task <beaconId> "命令"
  tai beacon out <beaconId>

通用
  --json 机器可读   --home 自定义数据目录   --eng 指定作业名
`;

async function main() {
  switch (cmd) {
    case 'help': case '--help': case '-h': console.log(HELP); break;

    case 'init': {
      homeDir(HOME);
      out({ home: homeDir(HOME), db: path.join(homeDir(HOME), 'tai.db') },
        `已初始化：${path.join(homeDir(HOME), 'tai.db')}`);
      break;
    }

    case 'eng': {
      if (sub === 'new' || sub === 'use') {
        const name = rest[0];
        if (!name) throw new Error('需要一个作业名');
        const e = S.ensureEngagement(db, name, flags.operator || '');
        if (flags.scope) db.prepare(`UPDATE engagement SET scope_note=? WHERE id=?`).run(flags.scope, e.id);
        setMeta(db, 'current_eng', e.name);
        out(e, `${sub === 'new' ? '作业就绪' : '已切换'}：${e.name} (${e.id})  ← 后续命令默认落到这里`);
      } else {
        const cur = getMeta(db, 'current_eng', 'default');
        const rows = S.listEngagements(db);
        out({ current: cur, engagements: rows },
          rows.length
            ? rows.map((r) => `${r.name === cur ? '*' : ' '} ${r.id}  ${r.name.padEnd(16)} ${r.scope_note || '-'}`).join('\n')
            : '（还没有作业，先 tai eng new 名字）');
      }
      break;
    }

    case 'asset': {
      if (sub === 'add') {
        if (!flags.kind || !flags.value) throw new Error('需要 --kind 和 --value');
        const a = S.addAsset(db, {
          engagement: ENG, kind: flags.kind, value: flags.value,
          port: flags.port, title: flags.title, banner: flags.banner,
          product: flags.product, version: flags.version, source: flags.source, notes: flags.notes,
        });
        out(a, `${a._updated ? '已更新' : '已入库'} ${a.id}  ${a.kind}:${a.value}${a.port ? ':' + a.port : ''}  ${a.c_segment}`);
      } else if (sub === 'stats') {
        const s = S.assetStats(db, ENG);
        out(s, `总数 ${s.total}\n` +
          `按类型: ${s.byKind.map((x) => `${x.kind}=${x.n}`).join('  ') || '-'}\n` +
          `按 C 段: ${s.bySegment.map((x) => `${x.c_segment}=${x.n}`).join('  ') || '-'}`);
      } else if (sub === 'graph') {
        const g = S.assetGraph(db, { from: flags.from || null, engagement: flags.from ? null : ENG, depth: Number(flags.depth || 3) });
        const label = (id) => { const n = g.nodes.find((x) => x.id === id); return n ? `${n.kind}:${n.value}` : id; };
        out(g, `节点 ${g.nodes.length} / 边 ${g.edges.length}\n` +
          g.edges.map((e) => `  ${label(e.from_id)} --[${e.relation}]--> ${label(e.to_id)}`).join('\n'));
      } else if (sub === 'timeline') {
        const t = S.assetTimeline(db, { engagement: ENG, day: flags.day || null });
        if (t.items) out(t, `${t.day}: ${t.items.length} 条\n` + t.items.map((i) => `  ${i.kind}  ${i.value}`).join('\n'));
        else out(t, t.summary.length ? t.summary.map((d) => `${d.day}  ${String(d.count).padStart(4)}  ${d.kinds.join(',')}`).join('\n') : '（无数据）');
      } else {
        const rows = S.queryAssets(db, { engagement: ENG, kind: flags.kind, c_segment: flags.seg, q: flags.q, limit: flags.limit || 200 });
        out(rows, rows.length
          ? rows.map((r) => `${r.id}  ${r.kind.padEnd(7)} ${(r.value + (r.port ? ':' + r.port : '')).padEnd(28)} ${r.c_segment.padEnd(18)} ${String(r.discovered_at).slice(0, 10)}`).join('\n')
          : '（空）');
      }
      break;
    }

    case 'link': {
      const [from, to, rel] = pos.slice(1);   // link 是纯位置参数命令，sub 就是 from
      if (!from || !to) throw new Error('用法: tai link <fromId> <toId> <relation>');
      const l = S.linkAssets(db, from, to, rel || 'depends', flags.note || '');
      out(l, `已连接 ${l.from_id} --[${l.relation}]--> ${l.to_id}`);
      break;
    }

    case 'vuln': {
      if (sub === 'add') {
        const v = S.addVuln(db, {
          engagement: ENG, title: flags.title, severity: flags.severity,
          status: flags.status, cve: flags.cve, asset_id: flags.asset,
          target: flags.target, evidence: flags.evidence,
        });
        out(v, `已记录 ${v.id}  [${v.severity}/${v.status}] ${v.title}`);
      } else {
        const rows = S.queryVulns(db, { engagement: ENG, severity: flags.severity, status: flags.status });
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.severity.padEnd(8)} ${r.status.padEnd(9)} ${r.title}`).join('\n') : '（空）');
      }
      break;
    }

    case 'cred': {
      if (sub === 'add') {
        const c = S.addCredential(db, {
          engagement: ENG, username: flags.username, secret: flags.secret,
          kind: flags.kind, asset_id: flags.asset, source: flags.source,
          self_created: Boolean(flags['self-created']), note: flags.note,
        });
        out(c, `已记录 ${c.id}  ${c.kind}:${c.username}  secret=${c.secret}（已加密落库）${c.self_created ? '（自建，不计分）' : ''}`);
      } else if (sub === 'reveal') {
        const c = S.revealCredential(db, rest[0]);
        out(c, `${c.username}  ${c.secret}`);
      } else if (sub === 'tested') {
        const r = S.testCredential(db, {
          credential_id: flags.cred, asset_id: flags.asset,
          ok: !flags.fail, note: flags.note || '',
        });
        out(r, `${flags.cred} × ${flags.asset} → ${r.ok ? '✓ 可登录' : '✗ 失败'}`);
      } else if (sub === 'matrix') {
        const m = S.credMatrix(db, { engagement: ENG });
        if (asJson) { out(m); break; }
        if (!m.rows.length || !m.assets.length) { out(m, '（凭据或 service 资产不足，矩阵为空）'); break; }
        const head = ['凭据'.padEnd(16), ...m.assets.map((a) => a.label.slice(0, 14).padEnd(15))].join(' ');
        const lines = [head, '-'.repeat(head.length)];
        for (const r of m.rows) {
          lines.push([`${r.username}${r.self_created ? '(自建)' : ''}`.padEnd(16), ...r.cells.map((c) => c.mark.padEnd(15))].join(' '));
        }
        lines.push('');
        lines.push(`未测凭据：${m.untested_public} 条`);
        out(m, lines.join('\n'));
      } else {
        const rows = S.listCredentials(db, { engagement: ENG });
        out(rows, rows.length
          ? rows.map((r) => `${r.id}  ${r.kind.padEnd(8)} ${r.username.padEnd(12)} ${r.secret.padEnd(8)} ${r.sealed ? '🔒' : '明文!'}  ${r.self_created ? '[自建]' : ''}`).join('\n')
          : '（空）');
      }
      break;
    }

    case 'shell': {
      if (sub === 'add') {
        const w = S.addWebshell(db, { engagement: ENG, url: flags.url, kind: flags.kind, asset_id: flags.asset, note: flags.note });
        out(w, `已记录 ${w.id}  ${w.kind}  ${w.url}`);
      } else {
        const rows = db.prepare(`SELECT * FROM webshell WHERE engagement_id=?`).all(engRow().id);
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.kind.padEnd(9)} ${r.status.padEnd(6)} ${r.url}`).join('\n') : '（空）');
      }
      break;
    }

    case 'tunnel': {
      if (sub === 'add') {
        const t = S.addTunnel(db, { engagement: ENG, kind: flags.kind, listen_port: flags.port, endpoint: flags.endpoint, entry_asset_id: flags.asset, note: flags.note });
        out(t, `已记录 ${t.id}  ${t.kind}  ${t.listen_port ?? '-'}  ${t.endpoint || ''}`);
      } else {
        const rows = db.prepare(`SELECT * FROM tunnel WHERE engagement_id=?`).all(engRow().id);
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.kind.padEnd(7)} ${String(r.listen_port ?? '-').padEnd(6)} ${r.endpoint || ''}`).join('\n') : '（空）');
      }
      break;
    }

    case 'chain': {
      if (sub === 'new') {
        const c = S.addChain(db, { engagement: ENG, name: rest[0], note: flags.note });
        out(c, `攻击链 ${c.id}  ${c.name}`);
      } else if (sub === 'step') {
        const cid = rest[0];
        if (!cid) throw new Error('用法: tai chain step <chainId> --stage ... --action ...');
        const s = S.addChainStep(db, {
          chain_id: cid, stage: flags.stage, action: flags.action, command: flags.command,
          asset_id: flags.asset, vuln_id: flags.vuln, credential_id: flags.cred,
          tunnel_id: flags.tunnel, ok: !flags.fail, note: flags.note,
        });
        out(s, `第 ${s.seq} 步 [${s.stage}] ${s.action}${s.command ? '' : '  ⚠ 没有命令'}`);
      } else if (sub === 'show') {
        const c = S.getChain(db, rest[0]);
        if (!c) throw new Error('没有这条链');
        out(c, `# ${c.name}  完整度 ${c.complete ? '✅' : '⚠ 有步骤缺命令'}\n` +
          c.steps.map((s) => `  ${String(s.seq).padStart(2)}. [${s.stage.padEnd(9)}] ${s.action}  ${s.ok ? '' : '(失败) '}${s.has_command ? '`' + String(s.command).slice(0, 60) + '`' : '**缺命令**'}  证据${s.evidence.length}`).join('\n'));
      } else {
        const rows = db.prepare(`SELECT * FROM chain WHERE engagement_id=?`).all(engRow().id);
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.name}`).join('\n') : '（空）');
      }
      break;
    }

    case 'poc': {
      if (sub === 'add') {
        const p = S.addPoc(db, { engagement: ENG, name: flags.name, category: flags.category, cve: flags.cve, path: flags.path, content: flags.content, verified: Boolean(flags.verified) });
        out(p, `POC ${p.id}  [${p.category}] ${p.name}${p.verified ? ' ✓已验证' : ''}`);
      } else {
        const rows = S.searchPoc(db, { engagement: ENG, q: flags.q, category: flags.category });
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.category.padEnd(10)} ${r.name}  ${r.cve || ''}`).join('\n') : '（空）');
      }
      break;
    }

    case 'evidence': {
      if (sub === 'add-file') {
        const file = rest[0] || flags.file;
        if (!file) throw new Error('需要文件路径');
        const e = S.addEvidenceFile(db, { engagement: ENG, file, kind: flags.kind, note: flags.note, asset_id: flags.asset, chain_step_id: flags.step });
        out(e, `证据 ${e.id}  ${e.kind}  ${e.bytes}B  sha256=${e.sha256.slice(0, 16)}…`);
      } else if (sub === 'add-note') {
        const e = S.addEvidenceInline(db, { engagement: ENG, body: rest[0] ?? flags.text ?? '', kind: 'note', note: flags.note, asset_id: flags.asset, chain_step_id: flags.step });
        out(e, `证据 ${e.id}  note  ${e.bytes}B  sha256=${e.sha256.slice(0, 16)}…`);
      } else if (sub === 'backfill') {
        const r = S.backfillEvidence(db, { home: HOME });
        out(r, `证据共 ${r.total} 条\n  已补副本 ${r.filled.length}\n  本来就有 ${r.already.length}\n  原文件丢失（补不回来）${r.broken.length}\n  内容与登记哈希不符 ${r.mismatch.length}` +
          (r.broken.length ? '\n丢失明细：\n' + r.broken.map((b) => `   ${b.id}  ref=${b.ref}`).join('\n') : '') +
          (r.mismatch.length ? '\n不符明细：\n' + r.mismatch.map((m) => `   ${m.id}  期望 ${m.expected.slice(0, 12)}… 实际 ${m.got.slice(0, 12)}…`).join('\n') : ''));
        if (r.broken.length || r.mismatch.length) process.exitCode = 2;
      } else if (sub === 'get') {
        const r = S.readEvidence(db, rest[0]);
        if (flags.out && r.buf) {
          fs.writeFileSync(flags.out, r.buf);
          out({ id: r.id, out: flags.out, integrity: r.integrity }, `已导出到 ${flags.out}（sha256 ${r.integrity ? '校验通过' : '不匹配!'}）`);
          if (!r.integrity) process.exitCode = 2;
        } else {
          out({ id: r.id, from: r.from, integrity: r.integrity, bytes: r.bytes, sha256: r.sha256 },
            r.from ? `来自 ${r.from}\n大小 ${r.bytes}B\nsha256 ${r.integrity ? '✓ 与登记一致' : '✗ 不一致（内容被改过）'}`
              : '⚠ 原始文件与副本都找不到了');
          if (!r.from || !r.integrity) process.exitCode = 2;
        }
      } else {
        const rows = S.listEvidence(db, { engagement: ENG, kind: flags.kind });
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.kind.padEnd(10)} ${String(r.bytes).padStart(8)}B  ${r.sha256.slice(0, 12)}…  ${r.ref}${r.stored_path ? '' : '  ⚠无副本'}`).join('\n') : '（空）');
      }
      break;
    }

    case 'event': {
      const rows = S.listEvents(db, { engagement: flags.all ? null : ENG });
      out(rows, rows.map((r) => `${r.at}  ${r.kind.padEnd(12)} ${r.subject}  ${r.payload}`).join('\n') || '（空）');
      break;
    }

    case 'role': {
      if (sub === 'ls') {
        const rows = R.listRoles(db);
        out(rows, rows.map((r) => `${r.role.padEnd(10)} ${r.title.padEnd(14)} ${r.custom ? '自定义' : '内置'}  ${r.length}B`).join('\n'));
      } else if (sub === 'view') {
        const v = R.roleView(db, rest[0]);
        out(v, `===== ${v.role} / ${v.title} ${v.custom ? '(自定义)' : '(内置)'} =====\n${v.prompt}`);
      } else if (sub === 'set') {
        const role = rest[0];
        const text = flags.file ? fs.readFileSync(flags.file, 'utf8') : flags.text;
        if (!text) throw new Error('需要 --file 或 --text');
        const r = R.setRolePrompt(db, role, text, flags.operator || '');
        out(r, `已覆盖 ${role}（${r.length}B）。回滚：tai role reset ${role}`);
      } else if (sub === 'reset') {
        const r = R.resetRolePrompt(db, rest[0] || 'all', flags.operator || '');
        out(r, `已回滚：${JSON.stringify(r)}`);
      } else {
        out(R.listRoles(db));
      }
      break;
    }

    case 'skill': {
      if (sub === 'ls') {
        const rows = SK.listSkills();
        out(rows, rows.length ? SK.formatSkillList() : '（skills 目录为空）');
      } else if (sub === 'read') {
        const s = SK.readSkill(rest[0] || flags.name);
        out(s, `===== ${s.name} [${s.category}] =====\n依赖：${s.requires.join(', ') || '无'}${s.env.length ? '  环境：' + s.env.join(', ') : ''}\n\n${s.body}`);
      } else if (sub === 'check') {
        if (rest[0]) {
          const r = SK.checkSkill(rest[0]);
          out(r, r.ready ? `✓ ${r.name} 可以跑（依赖：${r.requires.join(', ') || '无'}）`
            : `✗ ${r.name} 缺 ${r.missing.length} 项：\n` + r.missing.map((m) => `   - ${m.id}: ${m.reason}`).join('\n'));
          if (!r.ready) process.exitCode = 2;
        } else {
          const r = SK.checkAll();
          out(r, `技能 ${r.total} 篇，可直接跑 ${r.ready} 篇，受阻 ${r.blocked.length} 篇：\n` +
            r.blocked.map((b) => `  ✗ ${b.name.padEnd(22)} 缺 ${b.missing.map((m) => m.id).join(', ')}`).join('\n'));
        }
      } else {
        out(SK.listSkills(), SK.formatSkillList() || HELP);
      }
      break;
    }

    case 'crypt': {
      if (sub === 'migrate') {
        const r = CR.migratePlaintext(db, { home: HOME });
        out(r, `已加密 ${r.migrated} / ${r.total} 条遗留明文凭据`);
      } else {
        const s = CR.cryptoStatus(db, { home: HOME });
        out(s, `密钥来源：${s.source}\n凭据：密文 ${s.sealed} / 明文 ${s.plaintext}（共 ${s.total}）\n${s.warning}`);
        if (s.plaintext > 0) process.exitCode = 2;
      }
      break;
    }


    case 'scope': {
      if (sub === 'allow') {
        const r = SC.addAllow(db, rest.length ? rest : flags.entry);
        out(r, 'allowlist 现在：\n' + (r.allow.map((a) => '  ' + a).join('\n') || '  （空）'));
      } else if (sub === 'remove' || sub === 'rm') {
        const r = SC.removeAllow(db, rest[0]);
        out(r, '已移除，剩余：' + (r.allow.join(', ') || '（空）'));
      } else if (sub === 'mode') {
        const r = SC.setScopeMode(db, rest[0]);
        out(r, 'mode = ' + r.mode + '（' + SC.MODE_TITLES[r.mode] + '）');
      } else if (sub === 'check') {
        const r = SC.checkTarget(db, rest[0], { kind: flags.kind || 'host' });
        out(r, `${r.action.toUpperCase()}  ${r.host}\n模式：${r.mode}（${SC.MODE_TITLES[r.mode]}）\n理由：${r.reason}`);
        if (r.action === 'block') process.exitCode = 2;
      } else {
        out(SC.loadScope(db), SC.formatScope(db));
      }
      break;
    }

    case 'snap': {
      if (sub === 'take') {
        const s = S.takeSnapshot(db, { engagement: ENG, name: rest[0] || '' });
        out(s, `快照 ${s.id}  ${s.count} 条资产  ${s.taken_at}`);
      } else if (sub === 'diff') {
        const d = S.diffSnapshots(db, rest[0], rest[1]);
        const line = (x) => `  ${x.kind} ${x.value}${x.port ? ':' + x.port : ''}`;
        out(d, `A ${d.a.name}(${d.a.count}) → B ${d.b.name}(${d.b.count})\n` +
          `新增 ${d.summary.added} / 消失 ${d.summary.removed} / 变化 ${d.summary.changed}\n` +
          (d.added.length ? '新增：\n' + d.added.map(line).join('\n') + '\n' : '') +
          (d.removed.length ? '消失：\n' + d.removed.map(line).join('\n') + '\n' : '') +
          (d.changed.length ? '变化：\n' + d.changed.map((c) => `  ${c.from.value} :: ${c.from.banner} → ${c.to.banner}`).join('\n') : ''));
      } else {
        const rows = S.listSnapshots(db, { engagement: ENG });
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.taken_at}  ${r.name}  ${r.bytes}B`).join('\n') : '（还没有快照）');
      }
      break;
    }

    case 'flow': {
      if (sub === 'run') {
        if (!flags.set) throw new Error('需要 --set flow.json');
        const spec = FL.loadFlowSpec(flags.set);
        const runId = FL.createRun(db, spec, { engagement: ENG });
        const r = await FL.executeRun(db, runId, { home: HOME, cwd: flags.cwd || process.cwd(), until: flags.until || null, log: (m) => { if (!asJson) console.log(m); } });
        out(r, `flow ${runId} → ${r.status}（done ${r.done}/${r.total}，failed ${r.failed}）`);
        if (r.status === 'failed') process.exitCode = 3;
      } else if (sub === 'resume') {
        const r = await FL.resumeRun(db, rest[0], { home: HOME, log: (m) => { if (!asJson) console.log(m); } });
        out(r, `续跑 ${rest[0]} → ${r.status}（done ${r.done}/${r.total}）`);
      } else if (sub === 'show') {
        const r = FL.getRun(db, rest[0]);
        out(r, `# ${r.name}  ${r.status}  ${r.started_at}\n` +
          r.steps.map((s) => `  ${s.status === 'done' ? '✓' : s.status === 'failed' ? '✗' : s.status === 'running' ? '▶' : '·'} ${s.id.padEnd(16)} ${s.run}`).join('\n'));
      } else {
        const rows = FL.listRuns(db);
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.status.padEnd(8)} ${r.name}  ${r.started_at}`).join('\n') : '（还没有 flow）');
      }
      break;
    }

    case 'install': {
      if (sub === 'plan' || !sub) {
        const p = IN.plan(HOME);
        out(p, IN.formatPlan(p));
      } else if (sub === 'asset') {
        const a = await IN.resolveAsset(rest[0]);
        out(a, `${rest[0]} ${a.tag} → ${a.name} (${(a.size / 1048576).toFixed(1)}MB)\n${a.url}`);
      } else if (sub === 'fetch') {
        const id = rest[0];
        if (!id) throw new Error('用法: tai install fetch <工具> [--sha256 x] [--trust-first-use]');
        const r = await IN.install(db, id, {
          home: HOME, expected: flags.sha256 || '', trustFirstUse: Boolean(flags['trust-first-use']),
          onLog: (m) => { if (!asJson) console.log('  ' + m); },
        });
        out(r, `${r.installed ? '✓ 已装' : '⚠ 装完但没找到可执行文件'}：${r.id} ${r.tag}\n  目录 ${r.dir}\n  二进制 ${r.bin || '-'}\n  sha256 ${r.sha256}\n  ${r.hint}`);
        if (!r.installed) process.exitCode = 2;
      } else {
        out(IN.plan(HOME), IN.formatPlan(IN.plan(HOME)));
      }
      break;
    }

    case 'mcp': {
      const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
      const serverPath = path.resolve(here, '..', 'mcp', 'server.mjs');
      const entry = {
        command: process.execPath,
        args: [serverPath],
        env: { TAI_HOME: homeDir(HOME) },
      };
      const snippet = { mcpServers: { 'tai-kit': entry } };
      if (sub === 'snippet' || !sub) {
        out(snippet, '把下面这段合并进你的 MCP 客户端配置：\n\n' + JSON.stringify(snippet, null, 2));
      } else if (sub === 'register') {
        const target = flags.file;
        if (!target) throw new Error('需要 --file <配置文件路径>（含 mcpServers 键的 JSON）');
        if (!fs.existsSync(target)) throw new Error('文件不存在: ' + target);
        const raw = fs.readFileSync(target, 'utf8');
        let conf;
        try { conf = JSON.parse(raw); } catch (e) { throw new Error('目标不是合法 JSON: ' + e.message); }
        const backup = target + '.bak-' + Date.now();
        fs.writeFileSync(backup, raw, 'utf8');
        conf.mcpServers = conf.mcpServers || {};
        const existed = Boolean(conf.mcpServers['tai-kit']);
        conf.mcpServers['tai-kit'] = entry;
        fs.writeFileSync(target, JSON.stringify(conf, null, 2) + '\n', 'utf8');
        out({ target, backup, existed }, `${existed ? '已更新' : '已写入'} ${target}\n备份：${backup}\n回滚：copy "${backup}" "${target}"`);
      } else if (sub === 'self-test') {
        // 真起一次 stdio 握手，证明这个 server 能被任何 MCP 客户端接上
        const { spawnSync } = await import('node:child_process');
        const serverPath = path.join(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..', 'mcp', 'server.mjs');
        const msg = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {} } }) + '\n'
          + JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n';
        const r = spawnSync(process.execPath, [serverPath], {
          input: msg, encoding: 'utf8', timeout: 20000,
          env: { ...process.env, TAI_HOME: homeDir(HOME) },
        });
        const lines = String(r.stdout || '').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
        const init = lines.find((x) => x.id === 1);
        const list = lines.find((x) => x.id === 2);
        out({ ok: Boolean(init && list), server: init?.result?.serverInfo, tools: list?.result?.tools?.length },
          init && list
            ? `✓ 握手成功：${init.result.serverInfo.name} v${init.result.serverInfo.version}，暴露 ${list.result.tools.length} 个工具`
            : '✗ 握手失败：' + String(r.stderr || '').slice(0, 300));
        if (!init || !list) process.exitCode = 2;
      } else {
        out(snippet, JSON.stringify(snippet, null, 2));
      }
      break;
    }

    case 'preflight': {
      const only = flags.only ? String(flags.only).split(',').map((s) => s.trim()) : null;
      const res = P.preflight({ only });
      out(res, P.formatPreflight(res));
      if (!res.ok && flags.strict) process.exitCode = 2;
      break;
    }

    case 'report': {
      const md = RP.buildReport(db, { engagement: ENG, includeSecrets: Boolean(flags.secrets) });
      if (flags.o) {
        fs.mkdirSync(path.dirname(path.resolve(flags.o)), { recursive: true });
        fs.writeFileSync(flags.o, md, 'utf8');
        out({ file: path.resolve(flags.o), bytes: md.length }, `报告已写出：${path.resolve(flags.o)}（${md.length}B）`);
      } else out({ markdown: md }, md);
      break;
    }

    case 'job': {
      if (sub === 'enqueue') {
        const spec = rest.join(' ');
        if (!spec) throw new Error('需要命令');
        const j = JB.enqueue(db, { name: flags.name || spec.slice(0, 40), spec, engagement: ENG === 'default' ? null : ENG });
        out(j, `已入队 ${j.id}  ${j.name}`);
      } else if (sub === 'ls') {
        const rows = JB.list(db, { status: flags.status, limit: flags.limit || 50 });
        out(rows, rows.length ? rows.map((r) => `${r.id}  ${r.status.padEnd(12)} ${String(r.attempts)}x  ${r.name}`).join('\n') : '（空）');
      } else if (sub === 'run') {
        const j = JB.list(db, { id: rest[0] })[0];
        if (!j) throw new Error('没有这个作业');
        const fin = await JB.runOne(db, { ...j, status: 'running' }, { home: HOME });
        out(fin, `跑完：${fin.status}  exit=${fin.exit_code}\n日志：${fin.log_path}`);
      } else if (sub === 'worker') {
        const res = await JB.runWorker(db, { once: Boolean(flags.once), home: HOME });
        out(res, `收回 ${res.recovered.length} 个残留；本轮完成 ${res.done.length} 个`);
      } else if (sub === 'resume') {
        const j = JB.resume(db, rest[0]);
        out(j, `已重排 ${j.id} → queued（第 ${j.attempts} 次之前已试过）`);
      } else if (sub === 'log') {
        const j = JB.list(db, { id: rest[0] })[0];
        if (!j) throw new Error('没有这个作业');
        out({ job: j, log: JB.tailLog(j, HOME) }, JB.tailLog(j, HOME) || '（无日志）');
      } else {
        out(JB.list(db));
      }
      break;
    }

    case 'patch': {
      if (sub === 'unpack') {
        const asar = rest[0];
        const out2 = flags.out;
        if (!asar || !out2) throw new Error('用法: tai patch unpack <app.asar> --out <目录>');
        const info = PT.readAsarHeader(asar);
        const res = PT.extractAsar(asar, out2, { filter: flags.filter ? (p2) => p2.includes(flags.filter) : null });
        out({ header: { baseOffset: info.baseOffset, entries: info.files.length }, ...res },
          `解包 ${res.files} 个文件 / ${res.bytes}B → ${res.outDir}\n（原档未改动；条目表 ${info.files.length} 条）`);
      } else if (sub === 'doctor') {
        const r = PT.doctor(flags.resources);
        out(r, `自愈状态：${r.state}  —  ${r.detail}`);
        if (r.state === 'needs-repatch') process.exitCode = 3;
      } else if (sub === 'marker-set' || sub === 'marker-clear') {
        const p2 = sub === 'marker-set' ? PT.setMarker(flags.resources) : PT.clearMarker(flags.resources);
        out({ path: p2 }, `${sub === 'marker-set' ? '已写' : '已清'} marker: ${p2}`);
      } else {
        if (!flags.set) throw new Error('需要 --set 补丁集.json');
        const set = PT.loadPatchSet(flags.set);
        const root = flags.root || '';
        const fn = sub === 'apply' ? PT.applyPatches : sub === 'revert' ? PT.revertPatches : PT.verifyPatches;
        const res = sub === 'apply' ? fn(set, { root, dryRun: Boolean(flags['dry-run']), home: HOME })
          : sub === 'revert' ? fn(set, { root, home: HOME }) : fn(set, { root });
        out(res, `${sub} 「${res.set}」→ ${JSON.stringify(res.summary)}\n` +
          res.results.map((r) => `  ${r.status.padEnd(12)} ${r.id.padEnd(22)} ${r.detail}`).join('\n'));
      }
      break;
    }

    case 'beacon': {
      if (sub === 'ls') {
        const rows = db.prepare(`SELECT * FROM beacon ORDER BY last_seen DESC`).all();
        out(rows, rows.length ? rows.map((b) => `${b.id}  ${b.label.padEnd(16)} ${b.host.padEnd(20)} 上次 ${b.last_seen}`).join('\n') : '（没有上线）');
      } else if (sub === 'task') {
        const bid = rest[0], command = rest.slice(1).join(' ');
        if (!bid || !command) throw new Error('用法: tai beacon task <beaconId> "命令"');
        const t = { id: `bt_${Math.random().toString(16).slice(2, 14)}`, beacon_id: bid, command, status: 'pending', created_at: now() };
        db.prepare(`INSERT INTO beacon_task (id,beacon_id,command,status,created_at) VALUES (?,?,?,?,?)`)
          .run(t.id, t.beacon_id, t.command, t.status, t.created_at);
        out(t, `已下发 ${t.id} → ${bid}`);
      } else if (sub === 'out') {
        const rows = db.prepare(`SELECT * FROM beacon_task WHERE beacon_id=? ORDER BY rowid DESC LIMIT 20`).all(rest[0]);
        out(rows, rows.map((t) => `[${t.status}] ${t.command}\n${t.output || ''}`).join('\n---\n') || '（空）');
      }
      break;
    }

    default:
      console.log(HELP);
      process.exitCode = 1;
  }
}

main().then(() => process.exit(process.exitCode || 0)).catch((e) => {
  console.error('tai: ' + (e && e.message ? e.message : e));
  process.exit(1);
});
