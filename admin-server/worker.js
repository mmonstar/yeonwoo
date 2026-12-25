// 강의 사이트 서버 (Cloudflare Worker: yeonwoo-admin)
// 강의 목록, 수강 신청, 샘플 조회수를 보관합니다. 강의 목록은 누구나 읽을 수 있고, 나머지는 로그인한 관리자만 봅니다.
// 계정: 대표(admin)는 전부, 운영자는 강의·조회수·신청만 다룹니다. 계정 관리와 작업 기록은 대표만 봅니다.
// 비밀번호는 원문 대신 되돌릴 수 없는 해시로만 저장합니다.
// 비밀번호를 잊었을 때: 임의의 코드를 만들어 RESET_HASH(코드의 SHA-256, base64)와 RESET_EXP(만료 시각, ms)를
// 변수로 넣고 https://lecture.yeoksamlegal.com/#reset=코드 를 열면 한 번만 새로 정할 수 있습니다.
import { DurableObject } from 'cloudflare:workers';

const ORIGIN = 'https://lecture.yeoksamlegal.com';
const MIN = 6, HOUR = 3600e3, DAY = 24 * HOUR, SESSION = 7 * DAY;
const PER_IP = 5, IP_WINDOW = 15 * 60e3;     // 한 곳에서 15분에 5번
const PER_ALL = 30, ALL_WINDOW = HOUR;       // 전체 1시간에 30번
const APPLY_PER_IP = 5, APPLY_PER_ALL = 300;  // 수강 신청: 한 곳에서 1시간에 5번, 전체 하루 300번
const VIEW_PER_IP = 60, VIEW_GAP = 30 * 60e3; // 조회수: 한 곳에서 1시간에 60번, 같은 사람이 30분 안에 다시 보면 세지 않음
const KEEP = 365 * DAY;                       // 수강 신청 보관 기간. 사이트 신청서의 안내 문구와 같아야 합니다.
const OWNER = 'admin', STATUS = ['new', 'contacted', 'done'];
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
  const text = v => { if (typeof v !== 'string' || !v.trim()) throw new Fail(400, '분야와 강의명을 적어 주세요.'); return str(v, 300); };
  const out = {
    videos: Object.fromEntries(Object.entries(d.videos).map(([k, v]) => [str(k, 60), str(v, 500)])),
    courses: d.courses.map(c => ({ id: str(c?.id, 60), cat: str(c.cat, 100), t: str(c.t, 300), g: str(c.g, 10), yt: str(c.yt ?? '', 500), w: lines(c.w ?? []), l: lines(c.l ?? []) })),
  };
  // base: 기본 강의에서 고친 내용, hidden: 사이트에서 숨긴 강의 id. 이 값을 모르는 옛 화면이 저장하면 그대로 둡니다.
  if (d.base !== undefined) {
    if (!d.base || typeof d.base !== 'object') throw new Fail(400, '저장할 내용의 형식이 맞지 않습니다.');
    out.base = Object.fromEntries(Object.entries(d.base).map(([k, c]) => [str(k, 60), { cat: text(c?.cat), t: text(c.t), w: lines(c.w ?? []), l: lines(c.l ?? []) }]));
  }
  if (d.hidden !== undefined) out.hidden = lines(d.hidden);
  return out;
}
const day = t => new Date(t + 9 * HOUR).toISOString().slice(0, 10);   // 한국 날짜
const need = (v, max, name) => { const t = str(v, max).trim(); if (!t) throw new Fail(400, `${name} 항목을 확인해 주세요.`); return t; };

export class Admin extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, name TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS apps (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, name TEXT NOT NULL, company TEXT NOT NULL, email TEXT NOT NULL,
        phone TEXT NOT NULL, course TEXT NOT NULL, title TEXT NOT NULL, people TEXT NOT NULL, route TEXT NOT NULL, message TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'new', memo TEXT NOT NULL DEFAULT '');
      CREATE TABLE IF NOT EXISTS views (day TEXT NOT NULL, course TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, course));
      CREATE TABLE IF NOT EXISTS seen (k TEXT PRIMARY KEY, at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS log (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, who TEXT NOT NULL, what TEXT NOT NULL);`);
  }
  rows(q, ...a) { return this.sql.exec(q, ...a).toArray(); }
  // 작업 기록에는 신청자의 개인정보를 적지 않습니다.
  note(who, what) { this.sql.exec('INSERT INTO log (at, who, what) VALUES (?, ?, ?)', Date.now(), who, what); }
  // 하루에 한 번, 보관 기간이 지난 신청과 임시 기록을 지웁니다.
  async alarm() {
    const now = Date.now(), s = this.ctx.storage;
    this.sql.exec('DELETE FROM apps WHERE at < ?', now - KEEP);
    this.sql.exec('DELETE FROM log WHERE at < ?', now - KEEP);
    this.sql.exec('DELETE FROM seen WHERE at < ?', now - VIEW_GAP);
    for (const [k, v] of await s.list({ prefix: 'r:' })) if (now - v.t > DAY) await s.delete(k);
    await s.setAlarm(now + DAY);
  }
  async limit(key, max, window, msg) {
    const now = Date.now(), s = this.ctx.storage, k = `r:${key}`, old = await s.get(k);
    const v = old && now - old.t < window ? old : { n: 0, t: now };
    if (v.n >= max) throw new Fail(429, msg);
    v.n++;
    await s.put(k, v);
    if (!(await s.getAlarm())) await s.setAlarm(now + DAY);
  }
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
  async unlock(id, pw, ip) {
    if (id !== OWNER) {
      await this.attempt(ip);
      str(pw, 200);
      const [a] = this.rows('SELECT salt, hash FROM accounts WHERE id = ?', id);
      const ok = await checkHash(a || await hashPw('-'), pw);   // 없는 아이디도 같은 시간이 걸리게 합니다.
      if (!a || !ok) throw new Fail(403, '아이디나 비밀번호가 맞지 않습니다.');
      return this.passed(ip);
    }
    const s = this.ctx.storage, now = await s.get('pw'), box = now ? null : await s.get('box');
    if (!now && !box) throw new Fail(409, '아직 비밀번호를 정하지 않았습니다.');
    await this.attempt(ip);
    str(pw, 200);
    if (!(now ? await checkHash(now, pw) : await checkOld(box, pw))) throw new Fail(403, '아이디나 비밀번호가 맞지 않습니다.');
    if (box) { await s.put('pw', await hashPw(pw)); await s.delete('box'); }   // 새 방식으로 옮기고 보관하던 키는 지웁니다.
    await this.passed(ip);
  }
  async open(who) {
    const s = this.ctx.storage, now = Date.now();
    for (const [k, v] of await s.list({ prefix: 's:' })) if (v.exp < now) await s.delete(k);
    for (const [k, v] of await s.list({ prefix: 'f:' })) if (now - v.t > ALL_WINDOW) await s.delete(k);
    const id = b64(rand(32));
    await s.put(`s:${await sha(id)}`, { exp: now + SESSION, who });
    return id;
  }
  async signedIn(session) {
    const v = await this.ctx.storage.get(`s:${await sha(str(session, 100))}`);
    if (!v || v.exp < Date.now()) throw new Fail(401, '다시 로그인해 주세요.');
    const id = v.who || OWNER;   // 계정이 생기기 전의 로그인은 모두 대표입니다.
    if (id === OWNER) return { id, name: '대표', owner: true };
    const [a] = this.rows('SELECT name FROM accounts WHERE id = ?', id);
    if (!a) throw new Fail(401, '다시 로그인해 주세요.');
    return { id, name: a.name, owner: false };
  }
  async ownerIn(session) {
    const me = await this.signedIn(session);
    if (!me.owner) throw new Fail(403, '대표 계정만 할 수 있습니다.');
    return me;
  }
  async signOutAll(id) {
    const s = this.ctx.storage;
    for (const [k, v] of await s.list({ prefix: 's:' })) if ((v.who || OWNER) === id) await s.delete(k);
  }
  async setPw(id, pw) {
    const s = this.ctx.storage, v = await hashPw(pw);
    await this.signOutAll(id);   // 비밀번호가 바뀌면 그 계정의 다른 기기는 모두 로그아웃
    if (id === OWNER) { await s.put('pw', v); await s.delete('box'); }
    else this.sql.exec('UPDATE accounts SET salt = ?, hash = ? WHERE id = ?', v.salt, v.hash, id);
    return this.open(id);
  }
  async lectures() { return (await this.ctx.storage.get('lectures')) || { data: null, rev: 0 }; }
  // 누구나 받는 목록에서는 숨긴 강의의 내용을 뺍니다.
  async published() {
    const { data: d } = await this.lectures(), hide = new Set(d?.hidden);
    if (!hide.size) return d;
    const open = o => Object.fromEntries(Object.entries(o || {}).filter(([k]) => !hide.has(k)));
    return { ...d, videos: open(d.videos), base: open(d.base), courses: d.courses.filter(c => !hide.has(c.id)) };
  }
  async apply(b, ip) {
    if (b.website) return {};   // 사람에게 보이지 않는 칸을 채우면 자동 프로그램으로 보고 저장하지 않습니다.
    if (b.agree !== true) throw new Fail(400, '개인정보 동의 항목을 확인해 주세요.');
    const v = [need(b.name, 60, '이름'), str(b.company ?? '', 100).trim(), need(b.email, 200, '이메일'), need(b.phone, 40, '연락처'), need(b.course, 60, '신청 강의'),
      need(b.title, 300, '신청 강의'), str(b.people ?? '', 20), str(b.route ?? '', 20), str(b.message ?? '', 3000).trim()];
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v[2])) throw new Fail(400, '이메일 항목을 확인해 주세요.');
    if (v[3].replace(/\D/g, '').length < 9) throw new Fail(400, '연락처 항목을 확인해 주세요.');
    await this.limit(`a:${await sha(ip)}`, APPLY_PER_IP, HOUR, '짧은 시간에 여러 번 신청하셨습니다. 1시간 뒤 다시 시도해 주세요.');
    await this.limit('a:*', APPLY_PER_ALL, DAY, '지금은 신청이 많아 접수할 수 없습니다. 내일 다시 시도해 주세요.');
    this.sql.exec('INSERT INTO apps (at, name, company, email, phone, course, title, people, route, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', Date.now(), ...v);
    return { ok: true };
  }
  async view(b, ip) {
    const course = str(b.course, 60), d = await this.published();
    if (!(d?.videos[course] || d?.courses.find(c => c.id === course)?.yt)) return {};   // 샘플 영상이 있는 강의만 셉니다.
    const k = await sha(`${need(b.visitor, 60, '방문자')}:${course}`), now = Date.now();
    if (this.rows('SELECT 1 FROM seen WHERE k = ? AND at > ?', k, now - VIEW_GAP).length) return {};
    await this.limit(`v:${await sha(ip)}`, VIEW_PER_IP, HOUR, '잠시 뒤 다시 시도해 주세요.');
    this.sql.exec('INSERT OR REPLACE INTO seen (k, at) VALUES (?, ?)', k, now);
    this.sql.exec('INSERT INTO views (day, course, n) VALUES (?, ?, 1) ON CONFLICT DO UPDATE SET n = n + 1', day(now), course);
    return { ok: true };
  }

  async run(b, ip) {
    const s = this.ctx.storage;
    switch (b.action) {
      case 'apply': return this.apply(b, ip);
      case 'view': return this.view(b, ip);
      case 'login': {
        const id = str(b.id ?? OWNER, 30);
        await this.unlock(id, b.password, ip);
        return { session: await this.open(id) };
      }
      case 'change': {
        const id = str(b.id ?? OWNER, 30), next = checkPw(b.next);
        await this.unlock(id, b.password, ip);
        this.note(id, '비밀번호 변경');
        return { session: await this.setPw(id, next) };
      }
      case 'reset': {
        const pw = checkPw(b.password), code = await sha(str(b.code, 100)), { RESET_HASH: h, RESET_EXP: exp } = this.env;
        if (!h || !same(code, h) || Date.now() > Number(exp) || (await s.get('used')) === h) throw new Fail(403, '재설정 링크가 만료되었거나 이미 쓴 링크입니다.');
        await s.put('used', h);
        await s.delete(['f:*', `f:${ip}`]);
        this.note(OWNER, '재설정 링크로 비밀번호 변경');
        return { session: await this.setPw(OWNER, pw) };
      }
      case 'logout': await s.delete(`s:${await sha(str(b.session, 100))}`); return {};
      case 'read': { const me = await this.signedIn(b.session); return { ...await this.lectures(), me }; }
      case 'write': {
        const me = await this.signedIn(b.session), data = clean(b.data), what = str(b.note ?? '강의 저장', 400);
        return s.transaction(async () => {
          const { data: old, rev } = await this.lectures();
          if (b.rev !== rev) return { conflict: true };
          for (const k of ['base', 'hidden']) if (data[k] === undefined && old?.[k]) data[k] = old[k];
          await s.put('lectures', { data, rev: rev + 1 });
          this.note(me.id, what);
          return { ok: true };
        });
      }
      case 'inbox': {
        await this.signedIn(b.session);
        return {
          apps: this.rows('SELECT * FROM apps ORDER BY id DESC'),
          views: this.rows('SELECT day, course, n FROM views WHERE day > ? ORDER BY day', day(Date.now() - 400 * DAY)),
          today: day(Date.now()),
        };
      }
      case 'app-set': {
        const me = await this.signedIn(b.session), status = str(b.status, 20), memo = str(b.memo, 2000);
        if (!STATUS.includes(status) || !Number.isInteger(b.id)) throw new Fail(400, '입력한 내용을 확인해 주세요.');
        if (!this.rows('UPDATE apps SET status = ?, memo = ? WHERE id = ? RETURNING id', status, memo, b.id).length) throw new Fail(404, '이미 삭제된 신청입니다.');
        this.note(me.id, `신청 ${b.id}번 처리 상태·메모 저장`);
        return { ok: true };
      }
      case 'app-del': {
        const me = await this.signedIn(b.session);
        if (!Number.isInteger(b.id)) throw new Fail(400, '입력한 내용을 확인해 주세요.');
        this.sql.exec('DELETE FROM apps WHERE id = ?', b.id);
        this.note(me.id, `신청 ${b.id}번 삭제`);
        return { ok: true };
      }
      case 'app-export': {
        const me = await this.signedIn(b.session);
        this.note(me.id, '신청 목록 엑셀 내려받기');
        return { ok: true };
      }
      case 'team': {
        await this.ownerIn(b.session);
        return { accounts: this.rows('SELECT id, name, at FROM accounts ORDER BY at'), log: this.rows('SELECT at, who, what FROM log ORDER BY id DESC LIMIT 100') };
      }
      case 'account-add': {
        const me = await this.ownerIn(b.session), id = str(b.id, 30), name = need(b.name, 40, '이름'), pw = checkPw(b.password);
        if (!/^[a-z0-9][a-z0-9_-]{2,19}$/.test(id)) throw new Fail(400, '아이디는 영어 소문자와 숫자로 3~20자로 정해 주세요.');
        const v = await hashPw(pw);
        if (id === OWNER || this.rows('SELECT 1 FROM accounts WHERE id = ?', id).length) throw new Fail(409, '이미 있는 아이디입니다.');
        this.sql.exec('INSERT INTO accounts (id, name, salt, hash, at) VALUES (?, ?, ?, ?, ?)', id, name, v.salt, v.hash, Date.now());
        this.note(me.id, `운영자 계정 추가: ${id}`);
        return { ok: true };
      }
      case 'account-del': {
        const me = await this.ownerIn(b.session), id = str(b.id, 30);
        this.sql.exec('DELETE FROM accounts WHERE id = ?', id);
        await this.signOutAll(id);
        this.note(me.id, `운영자 계정 삭제: ${id}`);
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
    const admin = env.ADMIN.get(env.ADMIN.idFromName('admin'));
    if (req.method === 'GET') return reply(200, await admin.published());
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
