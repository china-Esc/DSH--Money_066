// 工具装机：从官方 release 拉二进制，装进 <home>/tools，并做 sha256 校验。
// 诚实原则：不内置"猜的"哈希。首次安装要么你给 --sha256，要么显式 --trust-first-use 记下观测值。
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { homeDir, sha256 } from './db.mjs';

const isWin = process.platform === 'win32';

/**
 * 目录：repo + 资产名正则。用 GitHub API 解析 latest release，
 * 避免把版本号写死写错。
 */
export const CATALOG = {
  ffuf:      { repo: 'ffuf/ffuf',               asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.tar\.gz$/, bin: isWin ? 'ffuf.exe' : 'ffuf', note: '目录/参数爆破' },
  nuclei:    { repo: 'projectdiscovery/nuclei', asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.zip$/, bin: isWin ? 'nuclei.exe' : 'nuclei', note: '模板化漏洞检测' },
  subfinder: { repo: 'projectdiscovery/subfinder', asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.zip$/, bin: isWin ? 'subfinder.exe' : 'subfinder', note: '子域枚举' },
  dnsx:      { repo: 'projectdiscovery/dnsx',   asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.zip$/, bin: isWin ? 'dnsx.exe' : 'dnsx', note: 'DNS 解析' },
  naabu:     { repo: 'projectdiscovery/naabu',  asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.zip$/, bin: isWin ? 'naabu.exe' : 'naabu', note: '端口扫描' },
  httpx:     { repo: 'projectdiscovery/httpx',  asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.zip$/, bin: isWin ? 'httpx.exe' : 'httpx', note: 'HTTP 存活与指纹' },
  katana:    { repo: 'projectdiscovery/katana', asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.zip$/, bin: isWin ? 'katana.exe' : 'katana', note: 'URI 爬取' },
  chisel:    { repo: 'jpillora/chisel',         asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.gz$/, bin: isWin ? 'chisel.exe' : 'chisel', note: 'HTTP 隧道' },
  frpc:      { repo: 'fatedier/frp',            asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.tar\.gz$/, bin: isWin ? 'frpc.exe' : 'frpc', note: '内网穿透客户端' },
  gogo:      { repo: 'chainreactors/gogo',      asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.zip$/, bin: isWin ? 'gogo.exe' : 'gogo', note: '内网指纹扫描' },
  fscan:     { repo: 'shadow1ng/fscan',         asset: isWin ? /windows_amd64\.zip$/ : /linux_amd64\.zip$/, bin: isWin ? 'fscan.exe' : 'fscan', note: '内网综合扫描' },
  masscan:   { repo: null, note: '需系统包管理器或源码编译（Windows 建议 WSL）', manual: true },
  nmap:      { repo: null, note: 'Windows 用官方 .exe 安装包（nmap.org/download），或 winget install Insecure.Nmap', manual: true },
  hashcat:   { repo: 'hashcat/hashcat',         asset: isWin ? /hashcat-[\d.]+\.zip$/ : /hashcat-[\d.]+\.7z$/, bin: isWin ? 'hashcat.exe' : 'hashcat', note: '离线破解' },
  hydra:     { repo: null, note: '**Unix 专用**，Windows 无官方二进制。用 WSL/Kali；或改用 ncrack（Windows 有构建）', unsupportedWin: true, manual: true },
  proxychains: { repo: null, note: '**Unix 专用**。Windows 上用 proxifier 或 netsh 端口转发替代', unsupportedWin: true, manual: true },
  impacket:  { repo: null, note: 'Python 包：`pip install impacket`，装完直接用 secretsdump.py 等', manual: true, pip: 'impacket' },
  msf:       { repo: null, note: 'Windows 无原生支持，用 Kali/WSL 或官方 Windows installer', manual: true },
};

function pinsPath(home) { return path.join(homeDir(home), 'pins.json'); }
function toolsDir(home) { const d = path.join(homeDir(home), 'tools'); fs.mkdirSync(d, { recursive: true }); return d; }

function readPins(home) {
  try { return JSON.parse(fs.readFileSync(pinsPath(home), 'utf8')); } catch { return {}; }
}
function writePins(home, pins) { fs.writeFileSync(pinsPath(home), JSON.stringify(pins, null, 2) + '\n', 'utf8'); }

/** 不联网的能力清单 */
export function plan(home = undefined) {
  const pins = readPins(home);
  const rows = Object.entries(CATALOG).map(([id, c]) => {
    const unsupported = isWin && c.unsupportedWin;
    const installed = fs.existsSync(path.join(toolsDir(home), id));
    return {
      id, note: c.note,
      status: unsupported ? 'unsupported' : c.manual ? 'manual' : 'installable',
      installed,
      pinned: Boolean(pins[id]),
      detail: unsupported ? '当前平台不支持' : c.note,
    };
  });
  return {
    platform: process.platform,
    rows,
    installable: rows.filter((r) => r.status === 'installable').map((r) => r.id),
    manual: rows.filter((r) => r.status === 'manual').map((r) => r.id),
    unsupported: rows.filter((r) => r.status === 'unsupported').map((r) => r.id),
  };
}

const UA = { 'user-agent': 'tai-kit-installer', accept: 'application/vnd.github+json' };

async function ghJson(url) {
  const r = await fetch(url, { headers: UA });
  if (!r.ok) throw new Error(`GitHub API ${r.status} ${r.statusText} (${url})`);
  return r.json();
}

/** 用 GitHub API 解析 latest release 里匹配正则的资产 */
export async function resolveAsset(id) {
  const c = CATALOG[id];
  if (!c) throw new Error('目录里没有这个工具: ' + id);
  if (!c.repo) throw new Error(`${id} 不能自动安装：${c.note}`);
  const rel = await ghJson(`https://api.github.com/repos/${c.repo}/releases/latest`);
  const hit = (rel.assets || []).find((a) => c.asset.test(a.name));
  if (!hit) throw new Error(`${c.repo} 的 latest release 里没有匹配 ${c.asset} 的资产（可用：${(rel.assets || []).map((a) => a.name).join(', ').slice(0, 300)}）`);
  return { tag: rel.tag_name, name: hit.name, url: hit.browser_download_url, size: hit.size };
}

/* ---------- 最小 ZIP 解析（store/deflate） ---------- */
function unzip(buf) {
  // 找 End of Central Directory
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 66000); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('不是合法 zip（找不到 EOCD）');
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  const out = [];
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error('zip 中央目录损坏');
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const localOff = buf.readUInt32LE(off + 42);
    const name = buf.subarray(off + 46, off + 46 + nameLen).toString('utf8');
    // 本地头长度
    const lnameLen = buf.readUInt16LE(localOff + 26);
    const lextraLen = buf.readUInt16LE(localOff + 28);
    const dataStart = localOff + 30 + lnameLen + lextraLen;
    const raw = buf.subarray(dataStart, dataStart + compSize);
    let data;
    if (method === 0) data = raw;
    else if (method === 8) data = zlib.inflateRawSync(raw);
    else throw new Error('不支持的压缩方式 ' + method + '（' + name + '）');
    if (!name.endsWith('/')) out.push({ name, data });
    off += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

/**
 * 可续传下载：文件断了下次接着下（Range），并做大小校验。
 * 这条网络实测 40KB/s 且会在中途断连，没有续传基本下不完 40MB 的东西。
 */
async function download(url, dest, { retries = 4, onLog = () => {} } = {}) {
  let total = 0;
  for (let attempt = 1; attempt <= retries; attempt++) {
    let have = fs.existsSync(dest) ? fs.statSync(dest).size : 0;
    const headers = { 'user-agent': 'tai-kit-installer' };
    if (have > 0) headers.range = 'bytes=' + have + '-';
    let r;
    try {
      r = await fetch(url, { headers, redirect: 'follow' });
    } catch (e) {
      onLog(`第 ${attempt} 次连接失败：${e.message}` + (have ? `（已有 ${(have / 1048576).toFixed(1)}MB，下次续传）` : ''));
      await new Promise((res) => setTimeout(res, 1500 * attempt));
      continue;
    }
    if (r.status === 416) {                       // 已经下完
      onLog('服务端返回 416：本地已完整');
      return dest;
    }
    if (!r.ok) throw new Error(`下载失败 ${r.status} ${r.statusText}`);
    total = Number(r.headers.get('content-length') || 0) + (r.status === 206 ? have : 0);
    if (r.status !== 206 && have > 0) {           // 不支持 Range，从头来
      onLog('服务端不支持续传，从头下载');
      fs.rmSync(dest, { force: true });
      have = 0;
    }
    const fd = fs.openSync(dest, have > 0 ? 'a' : 'w');
    let got = have;
    try {
      const reader = r.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        fs.writeSync(fd, value);
        got += value.length;
      }
    } catch (e) {
      onLog(`传输中断于 ${(got / 1048576).toFixed(1)}MB：${e.message}（下次从这里续）`);
    } finally {
      fs.closeSync(fd);
    }
    const size = fs.statSync(dest).size;
    if (total > 0 && size === total) { onLog(`下载完成 ${(size / 1048576).toFixed(1)}MB`); return dest; }
    if (total === 0) { onLog(`下载完成 ${(size / 1048576).toFixed(1)}MB（服务端未给长度）`); return dest; }
    onLog(`已有 ${(size / 1048576).toFixed(1)}/${(total / 1048576).toFixed(1)}MB，继续`);
    await new Promise((res) => setTimeout(res, 800));
  }
  const have = fs.existsSync(dest) ? fs.statSync(dest).size : 0;
  throw new Error(`多次重试仍未下完（${(have / 1048576).toFixed(1)}MB）。已保留临时文件，再跑一次会接着续传。`);
}

/**
 * 安装一个工具。
 * @param expected 期望的 sha256（强烈建议）
 * @param trustFirstUse 首次安装且未给 expected 时，记录观测哈希（TOFU）
 */
export async function install(db, id, { home = undefined, expected = '', trustFirstUse = false, onLog = () => {} } = {}) {
  const c = CATALOG[id];
  if (!c) throw new Error('目录里没有这个工具: ' + id);
  if (!c.repo) throw new Error(`${id} 不能自动安装：${c.note}`);
  if (isWin && c.unsupportedWin) throw new Error(`${id} 在 Windows 上不可用：${c.note}`);

  const asset = await resolveAsset(id);
  onLog(`解析到 ${id} ${asset.tag} → ${asset.name} (${(asset.size / 1048576).toFixed(1)} MB)`);

  const tmpDir = path.join(homeDir(home), 'tmp');
  fs.mkdirSync(tmpDir, { recursive: true });
  const tmpFile = path.join(tmpDir, asset.name);
  await download(asset.url, tmpFile, { onLog });
  const buf = fs.readFileSync(tmpFile);
  if (asset.size && buf.length !== asset.size) {
    throw new Error(`大小不符：期望 ${asset.size}B，实际 ${buf.length}B（临时文件已保留，再跑一次会续传）`);
  }
  const got = sha256(buf);
  onLog('sha256 = ' + got);

  const pins = readPins(home);
  const pinned = pins[id];
  if (expected) {
    if (got !== expected.toLowerCase()) throw new Error(`sha256 不匹配！\n  期望 ${expected}\n  实际 ${got}`);
    onLog('校验通过（--sha256）');
  } else if (pinned) {
    if (got !== pinned) throw new Error(`sha256 与已记录的 pin 不一致！\n  pin ${pinned}\n  实际 ${got}\n（若确认是官方新版本，删掉 pins.json 里该条或重新 --trust-first-use）`);
    onLog('校验通过（本地 pin）');
  } else if (trustFirstUse) {
    pins[id] = got;
    writePins(home, pins);
    onLog('已按 TOFU 记录 pin（首次信任）');
  } else {
    fs.rmSync(tmpFile, { force: true });
    throw new Error(`没有该工具的 sha256 pin。\n  观测到 ${got}\n  二选一：\n    tai install fetch ${id} --sha256 ${got}     # 你若信任官方来源\n    tai install fetch ${id} --trust-first-use     # 首次记录并信任`);
  }

  const dest = path.join(toolsDir(home), id);
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });

  if (/\.zip$/i.test(asset.name)) {
    for (const f of unzip(buf)) {
      const target = path.join(dest, path.basename(f.name));   // 只取平铺，不保留目录结构
      fs.writeFileSync(target, f.data);
      if (!isWin) { try { fs.chmodSync(target, 0o755); } catch {} }
    }
  } else if (/\.gz$|\.tar\.gz$/i.test(asset.name)) {
    const data = /\.tar\.gz$/i.test(asset.name) ? zlib.gunzipSync(buf) : zlib.gunzipSync(buf);
    if (/\.tar\.gz$/i.test(asset.name)) {
      // 最小 tar 解析（只取普通文件）
      let p = 0;
      while (p + 512 <= data.length) {
        const name = data.subarray(p, p + 100).toString('utf8').replace(/\0.*$/, '');
        if (!name) break;
        const size = parseInt(data.subarray(p + 124, p + 136).toString('utf8').replace(/\0.*$/, '').trim(), 8) || 0;
        const body = data.subarray(p + 512, p + 512 + size);
        if (size > 0 && !name.endsWith('/')) fs.writeFileSync(path.join(dest, path.basename(name)), body);
        p += 512 + Math.ceil(size / 512) * 512;
      }
    } else {
      fs.writeFileSync(path.join(dest, c.bin), data);
    }
    if (!isWin) { try { fs.chmodSync(path.join(dest, c.bin), 0o755); } catch {} }
  } else {
    fs.copyFileSync(tmpFile, path.join(dest, path.basename(asset.name)));
  }

  fs.rmSync(tmpFile, { force: true });
  const binPath = path.join(dest, c.bin);
  const ok = fs.existsSync(binPath);
  return {
    id, tag: asset.tag, asset: asset.name, sha256: got,
    dir: dest, bin: ok ? binPath : null,
    installed: ok,
    hint: ok ? '把该目录加进 PATH，或直接用绝对路径调用' : '安装完成但没找到预期的可执行文件名：' + c.bin,
  };
}

export function formatPlan(p) {
  const L = [];
  L.push('平台：' + p.platform);
  L.push('');
  L.push('【可一键装】' + (p.installable.length ? '' : ' 无'));
  for (const r of p.rows.filter((x) => x.status === 'installable')) {
    L.push(`  ${r.installed ? '✓' : ' '} ${r.id.padEnd(11)} ${r.pinned ? '已pin' : '未pin'}  ${r.note}`);
  }
  L.push('');
  L.push('【需手动】');
  for (const r of p.rows.filter((x) => x.status === 'manual')) L.push(`  - ${r.id.padEnd(11)} ${r.note}`);
  if (p.unsupported.length) {
    L.push('');
    L.push('【当前平台不支持】');
    for (const r of p.rows.filter((x) => x.status === 'unsupported')) L.push(`  ✗ ${r.id.padEnd(11)} ${r.note}`);
  }
  return L.join('\n');
}
