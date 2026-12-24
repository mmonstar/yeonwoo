// 관리자 비밀번호 서버 (Cloudflare Worker: yeonwoo-admin)
// GitHub 키를 비밀번호로 암호화해 보관하고, 로그인한 관리자의 저장만 data/lectures.json에 커밋합니다.
// 비밀번호와 키의 원문은 어디에도 저장하지 않습니다.
import { DurableObject } from 'cloudflare:workers';

const ORIGIN = 'https://lecture.yeoksamlegal.com';
const REPO = 'mmonstar/yeonwoo', FILE = 'data/lectures.json', BRANCH = 'main';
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

async function derive(secret, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(text, secret) {
  const salt = rand(16), iv = rand(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await derive(secret, salt), enc.encode(text));
  return { salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}
async function unseal(box, secret) {
  try {
    return dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, await derive(secret, unb64(box.salt)), unb64(box.ct)));
  } catch { return null; }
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
  async gh(token, path, method = 'GET', body) {
    const r = await fetch(`https://api.github.com/repos/${REPO}${path}`, {
      method, body: body && JSON.stringify(body),
      headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}`, 'User-Agent': 'lecture-admin', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    });
    if (r.status === 401) throw new Fail(424, 'GitHub 키가 맞지 않거나 만료되었습니다. 새 키로 비밀번호를 다시 정해 주세요.');
    return r;
  }

  // 틀린 횟수를 세어 막습니다. 확인하기 전에 먼저 한 번을 세므로 동시에 여러 번 보내도 한도를 넘지 못합니다.
  async attempt(ip) {
    const now = Date.now(), s = this.ctx.storage;
    const load = async (k, w) => { const v = await s.get(k); return v && now - v.t < w ? v : { n: 0, t: now }; };
    const mine = await load(`f:${ip}`, IP_WINDOW), all = await load('f:*', ALL_WINDOW);
    if (mine.n >= PER_IP) throw new Fail(429, '여러 번 틀려서 잠시 잠겼습니다. 15분 뒤 다시 시도해 주세요.');
    if (all.n >= PER_ALL) throw new Fail(429, '로그인 시도가 너무 많아 잠시 잠겼습니다. 1시간 뒤 다시 시도하거나 GitHub 키로 비밀번호를 다시 정해 주세요.');
    mine.n++; all.n++;
    await s.put({ [`f:${ip}`]: mine, 'f:*': all });
  }
  async passed(ip) {
    const s = this.ctx.storage, all = await s.get('f:*');
    await s.delete(`f:${ip}`);
    if (all) { all.n = Math.max(0, all.n - 1); await s.put('f:*', all); }
  }
  async unlock(pw, ip) {
    const box = await this.ctx.storage.get('box');
    if (!box) throw new Fail(409, '아직 비밀번호를 정하지 않았습니다. 아래에서 먼저 정해 주세요.');
    await this.attempt(ip);
    const token = await unseal(box, str(pw, 200));
    if (token === null) throw new Fail(403, '비밀번호가 맞지 않습니다.');
    await this.passed(ip);
    return token;
  }
  async open(token) {
    const s = this.ctx.storage, now = Date.now();
    for (const [k, v] of await s.list({ prefix: 's:' })) if (v.exp < now) await s.delete(k);
    for (const [k, v] of await s.list({ prefix: 'f:' })) if (now - v.t > ALL_WINDOW) await s.delete(k);
    const id = b64(rand(32));
    await s.put(`s:${await sha(id)}`, { box: await seal(token, id), exp: now + SESSION });
    return id;
  }
  async token(session) {
    const v = await this.ctx.storage.get(`s:${await sha(str(session, 100))}`);
    const t = v && v.exp > Date.now() ? await unseal(v.box, session) : null;
    if (!t) throw new Fail(401, '다시 로그인해 주세요.');
    return t;
  }
  async save(token, pw) {
    const s = this.ctx.storage, box = await seal(token, pw);
    const old = [...(await s.list({ prefix: 's:' })).keys()];   // 비밀번호가 바뀌면 다른 기기는 모두 로그아웃
    for (const k of old) await s.delete(k);
    await s.put('box', box);
    return this.open(token);
  }

  async run(b, ip) {
    switch (b.action) {
      case 'setup': {   // 저장소에 쓸 수 있는 GitHub 키를 가진 사람만 비밀번호를 정할 수 있습니다.
        const pw = checkPw(b.password), key = str(b.key, 300).trim();
        if (!/^[\w-]{20,}$/.test(key)) throw new Fail(400, 'GitHub 키를 확인해 주세요.');
        const r = await this.gh(key, '/git/blobs', 'POST', { content: 'ok' });
        if (!r.ok) throw new Fail(400, '이 키에는 저장 권한이 없습니다. yeonwoo 저장소의 Contents를 Read and write로 만들어 주세요.');
        await this.ctx.storage.delete('f:*');
        await this.ctx.storage.delete(`f:${ip}`);
        return { session: await this.save(key, pw) };
      }
      case 'login': return { session: await this.open(await this.unlock(b.password, ip)) };
      case 'change': {
        const next = checkPw(b.next);
        return { session: await this.save(await this.unlock(b.password, ip), next) };
      }
      case 'logout': await this.ctx.storage.delete(`s:${await sha(str(b.session, 100))}`); return {};
      case 'read': {
        const r = await this.gh(await this.token(b.session), `/contents/${FILE}?ref=${BRANCH}`);
        if (r.status === 404) return { data: null };
        if (!r.ok) throw new Fail(502, `데이터를 읽지 못했습니다. (${r.status})`);
        const j = await r.json();
        return { data: JSON.parse(dec.decode(unb64(j.content))), sha: j.sha };
      }
      case 'write': {
        const token = await this.token(b.session), data = clean(b.data);
        const r = await this.gh(token, `/contents/${FILE}`, 'PUT', {
          message: str(b.message, 400), branch: BRANCH, sha: b.sha === undefined ? undefined : str(b.sha, 64),
          content: b64(enc.encode(JSON.stringify(data, null, 2) + '\n')),
        });
        if (r.status === 409 || r.status === 422) return { conflict: true };
        if (!r.ok) throw new Fail(502, `저장하지 못했습니다. (${r.status})`);
        return { ok: true };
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
    if (req.headers.get('Origin') !== ORIGIN) return reply(403, { error: '강의 사이트에서만 쓸 수 있습니다.' });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { ...h, 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' } });
    if (req.method !== 'POST') return reply(405, { error: '알 수 없는 요청입니다.' });
    const text = await req.text();
    if (text.length > 1e6) return reply(413, { error: '저장할 내용이 너무 큽니다.' });
    let b; try { b = JSON.parse(text); } catch { }
    if (!b || typeof b !== 'object') return reply(400, { error: '입력한 내용을 확인해 주세요.' });
    const [status, body] = await env.ADMIN.get(env.ADMIN.idFromName('admin')).handle(b, req.headers.get('CF-Connecting-IP') || '-');
    return reply(status, body);
  },
};
