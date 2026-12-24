// 강의 목록 서버 (Cloudflare Worker: yeonwoo-admin)
// 강의 목록을 직접 보관합니다. 누구나 읽을 수 있고, 비밀번호로 로그인한 관리자만 고칠 수 있습니다.
// 비밀번호는 원문 대신 되돌릴 수 없는 해시로만 저장합니다.
// 비밀번호를 잊었을 때: 임의의 코드를 만들어 RESET_HASH(코드의 SHA-256, base64)와 RESET_EXP(만료 시각, ms)를
// 변수로 넣고 https://lecture.yeoksamlegal.com/#reset=코드 를 열면 한 번만 새로 정할 수 있습니다.
import { DurableObject } from 'cloudflare:workers';

const ORIGIN = 'https://lecture.yeoksamlegal.com';
const MIN = 6, HOUR = 3600e3, DAY = 24 * HOUR, SESSION = 30 * DAY;
const PER_IP = 5, IP_WINDOW = 15 * 60e3;     // 한 곳에서 15분에 5번
const PER_ALL = 30, ALL_WINDOW = HOUR;       // 전체 1시간에 30번
const WEAK = new Set(['123456', '1234567', '12345678', '123456789', '1234567890', '654321', '123123', '112233', '121212',
  'password', 'qwerty', 'abc123', 'admin1', 'admin123', 'yeonwoo', 'lecture', 'yeoksam', 'yeoksamlegal']);

class Fail extends Error { constructor(status, msg) { super(msg); this.status = status; } }

const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = b => { b = new Uint8Array(b); let o = ''; for (let i = 0; i < b.length; i += 0x8000) o += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(o); };
const unb64 = s => Uint8Array.from(atob(s.replace(/\s/g, '')), c => c.charCodeAt(0));
const rand = n => crypto.getRandomValues(new Uint8Array(n));

async function kdf(secret, salt, use, params) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, [use]);
  const p = { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 };
  return use === 'deriveBits' ? crypto.subtle.deriveBits(p, k, 256) : crypto.subtle.deriveKey(p, k, params, false, ['decrypt']);
}
async function hashPw(pw) {
  const salt = rand(16);
  return { salt: b64(salt), hash: b64(await kdf(pw, salt, 'deriveBits')) };
}
const same = (a, b) => { a = unb64(a); b = unb64(b); return a.byteLength === b.byteLength && crypto.subtle.timingSafeEqual(a, b); };
const checkHash = async (v, pw) => same(v.hash, b64(await kdf(pw, unb64(v.salt), 'deriveBits')));
// 2026-12-24 이전 방식(비밀번호로 암호화한 GitHub 키)으로 정한 비밀번호가 맞는지 확인합니다.
async function checkOld(box, pw) {
  try {
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, await kdf(pw, unb64(box.salt), 'deriveKey', { name: 'AES-GCM', length: 256 }), unb64(box.ct));
    return true;
  } catch { return false; }
}
const sha = async s => b64(await crypto.subtle.digest('SHA-256', enc.encode(s)));

const str = (v, max) => { if (typeof v !== 'string' || v.length > max) throw new Fail(400, '입력한 내용을 확인해 주세요.'); return v; };
function checkPw(v) {
  const p = str(v, 200);
  if (p.length < MIN) throw new Fail(400, `비밀번호는 ${MIN}자 이상으로 정해 주세요.`);
  if (WEAK.has(p.toLowerCase()) || /^(.)\1+$/.test(p)) throw new Fail(400, '너무 흔한 비밀번호입니다. 다른 것으로 정해 주세요.');
  return p;
}
// 정해진 모양의 값만 저장되도록 새로 만들어 돌려줍니다.
function clean(d) {
  if (!d || typeof d !== 'object' || !d.videos || typeof d.videos !== 'object' || !Array.isArray(d.courses) || d.courses.length > 500) throw new Fail(400, '저장할 내용의 형식이 맞지 않습니다.');
  const lines = a => { if (!Array.isArray(a) || a.length > 200) throw new Fail(400, '저장할 내용의 형식이 맞지 않습니다.'); return a.map(s => str(s, 500)); };
  return {
    videos: Object.fromEntries(Object.entries(d.videos).map(([k, v]) => [str(k, 60), str(v, 500)])),
    courses: d.courses.map(c => ({ id: str(c?.id, 60), cat: str(c.cat, 100), t: str(c.t, 300), g: str(c.g, 10), yt: str(c.yt ?? '', 500), w: lines(c.w ?? []), l: lines(c.l ?? []) })),
  };
}

export class Admin extends DurableObject {
  // 틀린 횟수를 세어 막습니다. 확인하기 전에 먼저 한 번을 세므로 동시에 여러 번 보내도 한도를 넘지 못합니다.
  async attempt(ip) {
    const now = Date.now(), s = this.ctx.storage;
    const load = async (k, w) => { const v = await s.get(k); return v && now - v.t < w ? v : { n: 0, t: now }; };
    const mine = await load(`f:${ip}`, IP_WINDOW), all = await load('f:*', ALL_WINDOW);
    if (mine.n >= PER_IP) throw new Fail(429, '여러 번 틀려서 잠시 잠겼습니다. 15분 뒤 다시 시도해 주세요.');
    if (all.n >= PER_ALL) throw new Fail(429, '로그인 시도가 너무 많아 잠시 잠겼습니다. 1시간 뒤 다시 시도하거나 비밀번호를 재설정해 주세요.');
    mine.n++; all.n++;
    await s.put({ [`f:${ip}`]: mine, 'f:*': all });
  }
  async passed(ip) {
    const s = this.ctx.storage, all = await s.get('f:*');
    await s.delete(`f:${ip}`);
    if (all) { all.n = Math.max(0, all.n - 1); await s.put('f:*', all); }
  }
  async unlock(pw, ip) {
    const s = this.ctx.storage, now = await s.get('pw'), box = now ? null : await s.get('box');
    if (!now && !box) throw new Fail(409, '아직 비밀번호를 정하지 않았습니다.');
    await this.attempt(ip);
    str(pw, 200);
    if (!(now ? await checkHash(now, pw) : await checkOld(box, pw))) throw new Fail(403, '비밀번호가 맞지 않습니다.');
    if (box) { await s.put('pw', await hashPw(pw)); await s.delete('box'); }   // 새 방식으로 옮기고 보관하던 키는 지웁니다.
    await this.passed(ip);
  }
  async open() {
    const s = this.ctx.storage, now = Date.now();
    for (const [k, v] of await s.list({ prefix: 's:' })) if (v.exp < now) await s.delete(k);
    for (const [k, v] of await s.list({ prefix: 'f:' })) if (now - v.t > ALL_WINDOW) await s.delete(k);
    const id = b64(rand(32));
    await s.put(`s:${await sha(id)}`, { exp: now + SESSION });
    return id;
  }
  async signedIn(session) {
    const k = `s:${await sha(str(session, 100))}`, v = await this.ctx.storage.get(k);
    if (!v || v.exp < Date.now()) throw new Fail(401, '다시 로그인해 주세요.');
    if (v.box) await this.ctx.storage.put(k, { exp: v.exp });   // 이전 방식에서 함께 보관하던 키를 지웁니다.
  }
  async setPw(pw) {
    const s = this.ctx.storage, v = await hashPw(pw);
    const old = [...(await s.list({ prefix: 's:' })).keys()];   // 비밀번호가 바뀌면 다른 기기는 모두 로그아웃
    for (const k of old) await s.delete(k);
    await s.put('pw', v);
    await s.delete('box');
    return this.open();
  }
  async lectures() { return (await this.ctx.storage.get('lectures')) || { data: null, rev: 0 }; }

  async run(b, ip) {
    const s = this.ctx.storage;
    switch (b.action) {
      case 'login': await this.unlock(b.password, ip); return { session: await this.open() };
      case 'change': {
        const next = checkPw(b.next);
        await this.unlock(b.password, ip);
        return { session: await this.setPw(next) };
      }
      case 'reset': {
        const pw = checkPw(b.password), code = await sha(str(b.code, 100)), { RESET_HASH: h, RESET_EXP: exp } = this.env;
        if (!h || !same(code, h) || Date.now() > Number(exp) || (await s.get('used')) === h) throw new Fail(403, '재설정 링크가 만료되었거나 이미 쓴 링크입니다.');
        await s.put('used', h);
        await s.delete(['f:*', `f:${ip}`]);
        return { session: await this.setPw(pw) };
      }
      case 'logout': await s.delete(`s:${await sha(str(b.session, 100))}`); return {};
      case 'read': await this.signedIn(b.session); return this.lectures();
      case 'write': {
        await this.signedIn(b.session);
        const data = clean(b.data);
        return s.transaction(async () => {
          const { rev } = await this.lectures();
          if (b.rev !== rev) return { conflict: true };
          await s.put('lectures', { data, rev: rev + 1 });
          return { ok: true };
        });
      }
    }
    throw new Fail(400, '알 수 없는 요청입니다.');
  }
  async handle(b, ip) {
    try { return [200, await this.run(b, ip)]; }
    catch (e) {
      if (e instanceof Fail) return [e.status, { error: e.message }];
      console.error(e.name);
      return [500, { error: '서버에 문제가 생겼습니다. 잠시 뒤 다시 시도해 주세요.' }];
    }
  }
}

export default {
  async fetch(req, env) {
    const h = { 'Access-Control-Allow-Origin': ORIGIN, Vary: 'Origin', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
    const reply = (status, body) => Response.json(body, { status, headers: h });
    const admin = env.ADMIN.get(env.ADMIN.idFromName('admin'));
    if (req.method === 'GET') return reply(200, (await admin.lectures()).data);
    if (req.headers.get('Origin') !== ORIGIN) return reply(403, { error: '강의 사이트에서만 쓸 수 있습니다.' });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { ...h, 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' } });
    if (req.method !== 'POST') return reply(405, { error: '알 수 없는 요청입니다.' });
    const text = await req.text();
    if (text.length > 1e6) return reply(413, { error: '저장할 내용이 너무 큽니다.' });
    let b; try { b = JSON.parse(text); } catch { }
    if (!b || typeof b !== 'object') return reply(400, { error: '입력한 내용을 확인해 주세요.' });
    const [status, body] = await admin.handle(b, req.headers.get('CF-Connecting-IP') || '-');
    return reply(status, body);
  },
};
