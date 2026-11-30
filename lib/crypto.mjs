// 凭据加密：口令 scrypt 派生 → AES-256-GCM。salt 落 meta，密钥不落库。
// 没给口令时退化为 keyfile（随机 32B），并在状态里明确标出降级风险。
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { homeDir } from './db.mjs';

const PREFIX = 'enc:v1:';
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, keylen: 32 };

function keyFilePath(home) { return path.join(homeDir(home), 'secret.key'); }

function metaGet(db, k) {
  const r = db.prepare(`SELECT v FROM meta WHERE k=?`).get(k);
  return r ? r.v : null;
}
function metaSet(db, k, v) {
  db.prepare(`INSERT INTO meta (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).run(k, String(v));
}

export function getKey(db, { home = undefined, passphrase = process.env.TAI_PASSPHRASE } = {}) {
  if (passphrase) {
    let saltB64 = metaGet(db, 'kdf_salt');
    if (!saltB64) { saltB64 = crypto.randomBytes(16).toString('base64'); metaSet(db, 'kdf_salt', saltB64); }
    const salt = Buffer.from(saltB64, 'base64');
    const key = crypto.scryptSync(String(passphrase), salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
    return { key, source: 'passphrase' };
  }
  const f = keyFilePath(home);
  if (!fs.existsSync(f)) {
    fs.writeFileSync(f, crypto.randomBytes(32).toString('base64'), { encoding: 'utf8', mode: 0o600 });
    try { fs.chmodSync(f, 0o600); } catch { /* Windows 权限位基本无效，靠目录 ACL */ }
  }
  const key = Buffer.from(fs.readFileSync(f, 'utf8').trim(), 'base64');
  if (key.length !== 32) throw new Error('keyfile 损坏（非 32 字节）：' + f);
  return { key, source: 'keyfile' };
}

export function seal(db, plain, opts = {}) {
  const text = String(plain ?? '');
  if (text === '') return '';
  const { key } = getKey(db, opts);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(Buffer.from(text, 'utf8')), c.final()]);
  return PREFIX + [iv.toString('base64'), c.getAuthTag().toString('base64'), ct.toString('base64')].join(':');
}

/** 兼容历史明文：无 enc: 前缀则原样返回（迁移期用） */
export function open(db, sealed, opts = {}) {
  const s = String(sealed ?? '');
  if (s === '') return '';
  if (!s.startsWith(PREFIX)) return s;
  const [ivB64, tagB64, ctB64] = s.slice(PREFIX.length).split(':');
  const { key } = getKey(db, opts);
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
  d.setAuthTag(Buffer.from(tagB64, 'base64'));
  return Buffer.concat([d.update(Buffer.from(ctB64, 'base64')), d.final()]).toString('utf8');
}

export function isSealed(v) { return String(v ?? '').startsWith(PREFIX); }

export function mask(plain) {
  const s = String(plain ?? '');
  return s ? s.slice(0, 2) + '***' : '';
}

/** 把遗留明文凭据全部加密（幂等） */
export function migratePlaintext(db, opts = {}) {
  const rows = db.prepare(`SELECT id, secret FROM credential`).all();
  let n = 0;
  for (const r of rows) {
    if (!r.secret || isSealed(r.secret)) continue;
    db.prepare(`UPDATE credential SET secret=? WHERE id=?`).run(seal(db, r.secret, opts), r.id);
    n++;
  }
  return { migrated: n, total: rows.length };
}

export function cryptoStatus(db, opts = {}) {
  const { source } = getKey(db, opts);
  const total = db.prepare(`SELECT COUNT(*) n FROM credential`).get().n;
  const plain = db.prepare(`SELECT COUNT(*) n FROM credential WHERE secret<>'' AND secret NOT LIKE 'enc:v1:%'`).get().n;
  return {
    source, total, plaintext: plain, sealed: total - plain,
    warning: source === 'keyfile'
      ? '当前用 keyfile 加密（未设口令）。keyfile 与 db 同目录 —— 能读目录的人两者都拿到。建议设 TAI_PASSPHRASE。'
      : '口令派生密钥（scrypt N=2^15）。db 泄露但口令不泄露时，凭据仍是密文。',
  };
}
