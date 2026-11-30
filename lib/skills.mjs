// 技能层：把"方法论"变成可查、可读、可体检的东西。
// 每篇 SKILL.md 带 frontmatter（name/category/requires/env），check 会真的去探本机能不能跑。
import fs from 'node:fs';
import path from 'node:path';
import { which } from './preflight.mjs';

export const SKILL_DIRS = [path.resolve(import.meta.dirname, '..', 'skills')];

function parseFront(text) {
  const m = text.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?/);
  if (!m) return { meta: {}, body: text };
  const meta = {};
  for (const line of m[1].split(/\r?\n/)) {
    const kv = line.match(/^([A-Za-z_]+)\s*:\s*(.*)$/);
    if (!kv) continue;
    let v = kv[2].trim();
    if (/^\[.*\]$/.test(v)) v = v.slice(1, -1).split(',').map((s) => s.trim()).filter(Boolean);
    meta[kv[1]] = v;
  }
  return { meta, body: text.slice(m[0].length) };
}

export function listSkills(dirs = SKILL_DIRS) {
  const out = [];
  for (const dir of dirs) {
    if (!fs.existsSync(dir)) continue;
    const walk = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (/\.md$/i.test(e.name)) {
          const { meta, body } = parseFront(fs.readFileSync(p, 'utf8'));
          out.push({
            name: meta.name || path.basename(e.name, '.md'),
            category: meta.category || '未分类',
            summary: meta.summary || body.split('\n').find((l) => l.trim() && !l.startsWith('#'))?.slice(0, 120) || '',
            requires: Array.isArray(meta.requires) ? meta.requires : (meta.requires ? [meta.requires] : []),
            env: Array.isArray(meta.env) ? meta.env : (meta.env ? [meta.env] : []),
            path: p,
            bytes: fs.statSync(p).size,
          });
        }
      }
    };
    walk(dir);
  }
  return out.sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
}

export function readSkill(name, dirs = SKILL_DIRS) {
  const hit = listSkills(dirs).find((s) => s.name === name);
  if (!hit) throw new Error(`没有这个技能：${name}`);
  const { meta, body } = parseFront(fs.readFileSync(hit.path, 'utf8'));
  return { ...hit, meta, body };
}

/** 体检：这个技能现在能不能真跑 */
export function checkSkill(name, dirs = SKILL_DIRS) {
  const s = readSkill(name, dirs);
  const missing = [];
  for (const bin of s.requires) {
    const p = which(bin);
    if (!p) missing.push({ kind: 'bin', id: bin, reason: `找不到可执行文件 ${bin}` });
  }
  for (const key of s.env) {
    if (!process.env[key]) missing.push({ kind: 'env', id: key, reason: `未设置环境变量 ${key}` });
  }
  return { name: s.name, ready: missing.length === 0, requires: s.requires, env: s.env, missing };
}

export function checkAll(dirs = SKILL_DIRS) {
  const rows = listSkills(dirs).map((s) => checkSkill(s.name, dirs));
  return {
    total: rows.length,
    ready: rows.filter((r) => r.ready).length,
    blocked: rows.filter((r) => !r.ready),
  };
}

export function formatSkillList(dirs = SKILL_DIRS) {
  const rows = listSkills(dirs);
  const byCat = new Map();
  for (const s of rows) {
    if (!byCat.has(s.category)) byCat.set(s.category, []);
    byCat.get(s.category).push(s);
  }
  const lines = [];
  for (const [cat, list] of byCat) {
    lines.push(`【${cat}】`);
    for (const s of list) lines.push(`  ${s.name.padEnd(22)} ${s.summary.slice(0, 78)}`);
  }
  return lines.join('\n');
}
