/**
 * Withdrawal Tracker — Membership Server (Cloudflare Workers + D1, free tier)
 *
 * ระบบสมาชิกจริง แยกจากแอดมินชัดเจน:
 *  - POST /v1/register        สมัครสมาชิก (คนแรกที่สมัครในระบบจะได้สิทธิ์ admin อัตโนมัติ)
 *  - POST /v1/login           เข้าสู่ระบบ -> คืน session token
 *  - POST /v1/logout          ออกจากระบบ (auth)
 *  - GET  /v1/me               ข้อมูลบัญชีตัวเอง (auth)
 *  - POST /v1/change-password เปลี่ยนรหัสผ่านตัวเอง (auth)
 *  - GET  /v1/data              โหลดข้อมูลแอปของตัวเอง (auth)
 *  - PUT  /v1/data              บันทึกข้อมูลแอปของตัวเอง (auth)
 *
 *  แอดมิน (role=admin เท่านั้น):
 *  - GET    /v1/admin/users            รายชื่อสมาชิกทั้งหมด
 *  - PATCH  /v1/admin/users/:id        แก้ role / active / รีเซ็ตรหัสผ่าน
 *  - DELETE /v1/admin/users/:id        ลบสมาชิก (ลบข้อมูลของสมาชิกนั้นด้วย)
 *  - GET    /v1/admin/users/:id/data   ดูข้อมูลแอปของสมาชิกคนนั้น
 *  - PUT    /v1/admin/users/:id/data   แก้ไขข้อมูลแอปของสมาชิกคนนั้น
 *  - GET    /v1/admin/audit            ประวัติการใช้งาน (login/register/แก้ไข ฯลฯ)
 *
 *  - GET/PUT/DELETE /v1/images[/:id]   รูปสลิปของตัวเอง (ซิงก์ข้ามเครื่อง)
 *  - POST   /v1/admin/users            แอดมินสร้างบัญชีสมาชิก (บังคับเปลี่ยนรหัสครั้งแรก)
 *  - GET    /v1/config                 สถานะระบบ (เปิด/ปิดรับสมัคร) — เปิดสาธารณะ
 *  - PUT    /v1/admin/config           แอดมินเปิด/ปิดรับสมัครสมาชิกใหม่
 *  - DELETE /v1/admin/audit            แอดมินล้างประวัติการใช้งาน
 *
 * รหัสผ่าน: เบราว์เซอร์ทำ PBKDF2 (210,000 รอบ) แล้วส่ง "ค่าที่ derive แล้ว" (43 ตัวอักษร base64url) มาเป็นฟิลด์ password
 *   เซิร์ฟเวอร์ไม่เห็นรหัสผ่านจริง และ hash ซ้ำอีกชั้น (Workers จำกัด PBKDF2 ≤ 100,000 รอบและ CPU ของแผนฟรีต่ำ)
 *
 * ต้อง bind D1 database ชื่อ DB (ตารางสร้างอัตโนมัติตอนเรียกครั้งแรก)
 * ตั้ง secret ชื่อ INVITE_KEY (ไม่บังคับ) เพื่อจำกัดว่าใครสมัครสมาชิกใหม่ได้
 *   -> ถ้าตั้งไว้ ผู้สมัครต้องส่ง header X-Invite ให้ตรงกัน
 */

const USERNAME_RE = /^[A-Za-z0-9_.\-]{3,32}$/;
const ID_RE = /^[A-Za-z0-9_-]{8,40}$/;
const MAX_IMG = 1_400_000; // ตัวอักษร base64 ต่อรูป
const MAX_IMGS_PER_USER = 3000;
const IMG_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_DATA = 1_900_000; // ไบต์ ต่อก้อนข้อมูลผู้ใช้ 1 คน (D1 จำกัดแถวละ 2 MB)
const PBKDF2_ITER = 10_000; // ชั้นที่สองบนเซิร์ฟเวอร์ (ชั้นแรกหนักๆ ทำที่เบราว์เซอร์)
const SECRET_RE = /^[A-Za-z0-9_-]{43}$/;
const SESSION_DAYS = 30;

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Invite',
  'Access-Control-Max-Age': '86400',
};
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...CORS } });
const fail = (status, error) => json({ ok: false, error }, status);

/* ---------- crypto helpers ---------- */
function b64(bytes) { let s = ''; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const bin = atob(s); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
function randToken(nBytes) { const a = new Uint8Array(nBytes); crypto.getRandomValues(a); return b64(a); }
async function sha256b64(text) { const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)); return b64(new Uint8Array(d)); }
async function pbkdf2(password, saltB64, iter) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: unb64(saltB64), iterations: iter, hash: 'SHA-256' }, k, 256);
  return b64(new Uint8Array(bits));
}
function safeEq(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
function newId() { return randToken(12).replace(/[^A-Za-z0-9]/g, '').slice(0, 16) || randToken(12); }

/* ---------- db init ---------- */
const readyMap = new WeakMap();
function init(db) {
  let ready = readyMap.get(db);
  if (!ready) {
    ready = db.batch([
      db.prepare(`CREATE TABLE IF NOT EXISTS users(
        id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL,
        iter INTEGER NOT NULL, role TEXT NOT NULL DEFAULT 'user', active INTEGER NOT NULL DEFAULT 1,
        must_change INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL)`),
      db.prepare(`CREATE TABLE IF NOT EXISTS sessions(
        token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL)`),
      db.prepare(`CREATE TABLE IF NOT EXISTS user_data(
        user_id TEXT PRIMARY KEY, blob TEXT NOT NULL DEFAULT '', updated INTEGER NOT NULL DEFAULT 0)`),
      db.prepare(`CREATE TABLE IF NOT EXISTS audit(
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, username TEXT, action TEXT NOT NULL,
        detail TEXT, ts INTEGER NOT NULL)`),
      db.prepare('CREATE TABLE IF NOT EXISTS config(k TEXT PRIMARY KEY, v TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS images(user_id TEXT NOT NULL, id TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(user_id,id))'),
      db.prepare('CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)'),
      db.prepare('CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts)'),
    ]).catch(e => { readyMap.delete(db); throw e; });
    readyMap.set(db, ready);
  }
  return ready;
}

async function readBody(req) {
  const text = await req.text();
  if (text.length > 2_100_000) throw new Error('too_large');
  if (!text) return {};
  try { const o = JSON.parse(text); if (!o || typeof o !== 'object') throw 0; return o; } catch { throw new Error('bad_json'); }
}

async function logAudit(env, userId, username, action, detail) {
  try { await env.DB.prepare('INSERT INTO audit(user_id,username,action,detail,ts) VALUES(?,?,?,?,?)').bind(userId || null, username || null, action, detail || '', Date.now()).run(); } catch {}
}

/* ---------- auth ---------- */
async function currentUser(env, req) {
  const m = /^Bearer (\S+)$/.exec(req.headers.get('Authorization') || '');
  if (!m) return null;
  const th = await sha256b64('sess:' + m[1]);
  const row = await env.DB.prepare('SELECT s.user_id AS uid, s.expires AS exp, u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?').bind(th).first();
  if (!row) return null;
  if (row.exp < Date.now()) { await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(th).run(); return null; }
  if (!row.active) return null;
  return { id: row.id, username: row.username, role: row.role, mustChange: !!row.must_change };
}
function publicUser(u) { return { id: u.id, username: u.username, role: u.role, active: !!u.active, mustChange: !!u.must_change, created: u.created }; }

async function register(env, body, req) {
  if (env.INVITE_KEY && !safeEq(String(req.headers.get('X-Invite') || ''), String(env.INVITE_KEY))) return fail(403, 'invite_required');
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!USERNAME_RE.test(username)) return fail(400, 'bad_username');
  if (!SECRET_RE.test(password)) return fail(400, 'bad_password');
  const countRow = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
  const isFirst = !countRow || !countRow.n;
  if (!isFirst && !(await registrationOpen(env))) return fail(403, 'registration_closed');
  const exists = await env.DB.prepare('SELECT 1 FROM users WHERE username=?').bind(username).first();
  if (exists) return fail(409, 'username_taken');
  const id = newId();
  const salt = randToken(16);
  const hash = await pbkdf2(password, salt, PBKDF2_ITER);
  await env.DB.prepare('INSERT INTO users(id,username,salt,hash,iter,role,active,must_change,created) VALUES(?,?,?,?,?,?,1,0,?)')
    .bind(id, username, salt, hash, PBKDF2_ITER, isFirst ? 'admin' : 'user', Date.now()).run();
  await env.DB.prepare('INSERT INTO user_data(user_id,blob,updated) VALUES(?,?,?)').bind(id, '', 0).run();
  await logAudit(env, id, username, isFirst ? 'สมัครสมาชิก (แอดมินคนแรก)' : 'สมัครสมาชิก', '');
  return json({ ok: true, user: publicUser({ id, username, role: isFirst ? 'admin' : 'user', active: 1, must_change: 0, created: Date.now() }) });
}

async function login(env, body) {
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!USERNAME_RE.test(username) || !SECRET_RE.test(password)) return fail(401, 'invalid_credentials');
  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM audit WHERE username=? AND action='ล็อกอินล้มเหลว' AND ts>?").bind(username, Date.now() - 600000).first();
  if (recent && recent.n >= 10) return fail(429, 'too_many_attempts');
  const row = await env.DB.prepare('SELECT * FROM users WHERE username=?').bind(username).first();
  if (!row) return fail(401, 'invalid_credentials');
  if (!row.active) return fail(403, 'account_disabled');
  const h = await pbkdf2(password, row.salt, row.iter);
  if (!safeEq(h, row.hash)) { await logAudit(env, row.id, username, 'ล็อกอินล้มเหลว', ''); return fail(401, 'invalid_credentials'); }
  const token = randToken(32);
  const th = await sha256b64('sess:' + token);
  const expires = Date.now() + SESSION_DAYS * 86400000;
  await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,created,expires) VALUES(?,?,?,?)').bind(th, row.id, Date.now(), expires).run();
  await logAudit(env, row.id, username, 'เข้าสู่ระบบ', '');
  return json({ ok: true, token, user: publicUser(row) });
}

async function logout(env, user, req) {
  const m = /^Bearer (\S+)$/.exec(req.headers.get('Authorization') || '');
  if (m) { const th = await sha256b64('sess:' + m[1]); await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(th).run(); }
  await logAudit(env, user.id, user.username, 'ออกจากระบบ', '');
  return json({ ok: true });
}

async function changePassword(env, user, body) {
  const oldPw = String(body.oldPassword || ''), newPw = String(body.newPassword || '');
  if (!SECRET_RE.test(newPw)) return fail(400, 'bad_password');
  const row = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(user.id).first();
  if (!row) return fail(404, 'not_found');
  if (!row.must_change) {
    if (!SECRET_RE.test(oldPw)) return fail(401, 'invalid_credentials');
    const h = await pbkdf2(oldPw, row.salt, row.iter);
    if (!safeEq(h, row.hash)) return fail(401, 'invalid_credentials');
  }
  const salt = randToken(16);
  const hash = await pbkdf2(newPw, salt, PBKDF2_ITER);
  await env.DB.prepare('UPDATE users SET salt=?,hash=?,iter=?,must_change=0 WHERE id=?').bind(salt, hash, PBKDF2_ITER, user.id).run();
  await logAudit(env, user.id, user.username, 'เปลี่ยนรหัสผ่าน', '');
  return json({ ok: true });
}

/* ---------- user data ---------- */
async function getData(env, user) {
  const row = await env.DB.prepare('SELECT blob, updated FROM user_data WHERE user_id=?').bind(user.id).first();
  return json({ ok: true, blob: row ? row.blob : '', updated: row ? row.updated : 0 });
}
async function putData(env, user, body) {
  const blob = String(body.blob ?? '');
  if (new TextEncoder().encode(blob).length > MAX_DATA) return fail(413, 'too_large');
  const baseUpdated = Number(body.baseUpdated) || 0;
  const row = await env.DB.prepare('SELECT updated FROM user_data WHERE user_id=?').bind(user.id).first();
  if (row && baseUpdated && row.updated > baseUpdated) return fail(409, 'conflict'); // มีการบันทึกใหม่กว่าจากเครื่องอื่นแล้ว
  const now = Date.now();
  await env.DB.prepare('INSERT INTO user_data(user_id,blob,updated) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET blob=excluded.blob, updated=excluded.updated')
    .bind(user.id, blob, now).run();
  return json({ ok: true, updated: now });
}

/* ---------- images ---------- */
async function imgList(env, user) {
  const rs = await env.DB.prepare('SELECT id, created FROM images WHERE user_id=?').bind(user.id).all();
  return json({ ok: true, images: rs.results || [] });
}
async function imgPut(env, user, id, body) {
  const type = /^image\/(jpeg|png|webp|gif)$/.test(String(body.type || '')) ? String(body.type) : 'image/jpeg';
  const data = String(body.data || '');
  if (!data || data.length > MAX_IMG || !/^[A-Za-z0-9+/=_-]+$/.test(data)) return fail(400, 'bad_image');
  const ex = await env.DB.prepare('SELECT 1 AS x FROM images WHERE user_id=? AND id=?').bind(user.id, id).first();
  if (!ex) {
    const c = await env.DB.prepare('SELECT COUNT(*) AS n FROM images WHERE user_id=?').bind(user.id).first();
    if (c && c.n >= MAX_IMGS_PER_USER) return fail(413, 'too_many_images');
  }
  await env.DB.prepare('INSERT INTO images(user_id,id,type,data,created) VALUES(?,?,?,?,?) ON CONFLICT(user_id,id) DO UPDATE SET type=excluded.type, data=excluded.data')
    .bind(user.id, id, type, data, Date.now()).run();
  return json({ ok: true });
}
async function imgGet(env, user, id) {
  const r = await env.DB.prepare('SELECT type, data FROM images WHERE user_id=? AND id=?').bind(user.id, id).first();
  if (!r) return fail(404, 'not_found');
  return json({ ok: true, type: r.type, data: r.data });
}
async function imgDelete(env, user, id) {
  await env.DB.prepare('DELETE FROM images WHERE user_id=? AND id=?').bind(user.id, id).run();
  return json({ ok: true });
}

/* ---------- system config ---------- */
async function registrationOpen(env) {
  const r = await env.DB.prepare("SELECT v FROM config WHERE k='registration'").first();
  return !r || r.v !== 'closed';
}
async function publicConfig(env) {
  return json({ ok: true, registration: await registrationOpen(env), invite: !!env.INVITE_KEY });
}
async function adminSetConfig(env, admin, body) {
  if (typeof body.registration !== 'boolean') return fail(400, 'nothing_to_update');
  await env.DB.prepare("INSERT INTO config(k,v) VALUES('registration',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(body.registration ? 'open' : 'closed').run();
  await logAudit(env, admin.id, admin.username, 'แอดมินตั้งค่าระบบ', body.registration ? 'เปิดรับสมัคร' : 'ปิดรับสมัคร');
  return json({ ok: true, registration: body.registration });
}
async function adminClearAudit(env, admin) {
  await env.DB.prepare('DELETE FROM audit').run();
  await logAudit(env, admin.id, admin.username, 'แอดมินล้างประวัติการใช้งาน', '');
  return json({ ok: true });
}

/* ---------- admin ---------- */
function requireAdmin(user) { return user && user.role === 'admin'; }

async function adminCreateUser(env, admin, body) {
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  const role = body.role === 'admin' ? 'admin' : 'user';
  if (!USERNAME_RE.test(username)) return fail(400, 'bad_username');
  if (!SECRET_RE.test(password)) return fail(400, 'bad_password');
  const exists = await env.DB.prepare('SELECT 1 FROM users WHERE username=?').bind(username).first();
  if (exists) return fail(409, 'username_taken');
  const id = newId(), salt = randToken(16), hash = await pbkdf2(password, salt, PBKDF2_ITER);
  await env.DB.prepare('INSERT INTO users(id,username,salt,hash,iter,role,active,must_change,created) VALUES(?,?,?,?,?,?,1,1,?)')
    .bind(id, username, salt, hash, PBKDF2_ITER, role, Date.now()).run();
  await env.DB.prepare('INSERT INTO user_data(user_id,blob,updated) VALUES(?,?,?)').bind(id, '', 0).run();
  await logAudit(env, admin.id, admin.username, 'แอดมินสร้างบัญชี', `${username} (${role})`);
  return json({ ok: true });
}
async function adminListUsers(env) {
  const rs = await env.DB.prepare('SELECT * FROM users ORDER BY created ASC').all();
  return json({ ok: true, users: (rs.results || []).map(publicUser) });
}
async function adminPatchUser(env, admin, id, body) {
  if (!ID_RE.test(id)) return fail(400, 'bad_request');
  const row = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
  if (!row) return fail(404, 'not_found');
  if (id === admin.id && body.role && body.role !== 'admin') return fail(400, 'cannot_demote_self');
  if (id === admin.id && body.active === false) return fail(400, 'cannot_disable_self');
  const sets = [], vals = [];
  if (body.role === 'admin' || body.role === 'user') { sets.push('role=?'); vals.push(body.role); }
  if (typeof body.active === 'boolean') { sets.push('active=?'); vals.push(body.active ? 1 : 0); }
  if (body.resetPassword) {
    const tmp = String(body.resetPassword);
    if (!SECRET_RE.test(tmp)) return fail(400, 'bad_password');
    const salt = randToken(16), hash = await pbkdf2(tmp, salt, PBKDF2_ITER);
    sets.push('salt=?', 'hash=?', 'iter=?', 'must_change=1'); vals.push(salt, hash, PBKDF2_ITER);
  }
  if (!sets.length) return fail(400, 'nothing_to_update');
  vals.push(id);
  await env.DB.prepare(`UPDATE users SET ${sets.join(',')} WHERE id=?`).bind(...vals).run();
  if (body.active === false) await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(id).run();
  await logAudit(env, admin.id, admin.username, 'แอดมินแก้ไขสมาชิก', `${row.username}: ${JSON.stringify(body)}`);
  const updated = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
  return json({ ok: true, user: publicUser(updated) });
}
async function adminDeleteUser(env, admin, id) {
  if (!ID_RE.test(id)) return fail(400, 'bad_request');
  if (id === admin.id) return fail(400, 'cannot_delete_self');
  const row = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
  if (!row) return fail(404, 'not_found');
  await env.DB.batch([
    env.DB.prepare('DELETE FROM users WHERE id=?').bind(id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(id),
    env.DB.prepare('DELETE FROM user_data WHERE user_id=?').bind(id),
    env.DB.prepare('DELETE FROM images WHERE user_id=?').bind(id),
  ]);
  await logAudit(env, admin.id, admin.username, 'แอดมินลบสมาชิก', row.username);
  return json({ ok: true });
}
async function adminGetUserData(env, id) {
  if (!ID_RE.test(id)) return fail(400, 'bad_request');
  const row = await env.DB.prepare('SELECT blob, updated FROM user_data WHERE user_id=?').bind(id).first();
  if (!row) return fail(404, 'not_found');
  return json({ ok: true, blob: row.blob, updated: row.updated });
}
async function adminPutUserData(env, admin, id, body) {
  if (!ID_RE.test(id)) return fail(400, 'bad_request');
  const user = await env.DB.prepare('SELECT username FROM users WHERE id=?').bind(id).first();
  if (!user) return fail(404, 'not_found');
  const blob = String(body.blob ?? '');
  if (new TextEncoder().encode(blob).length > MAX_DATA) return fail(413, 'too_large');
  const now = Date.now();
  await env.DB.prepare('INSERT INTO user_data(user_id,blob,updated) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET blob=excluded.blob, updated=excluded.updated')
    .bind(id, blob, now).run();
  await logAudit(env, admin.id, admin.username, 'แอดมินแก้ไขข้อมูลสมาชิก', user.username);
  return json({ ok: true, updated: now });
}
async function adminAudit(env) {
  const rs = await env.DB.prepare('SELECT id,username,action,detail,ts FROM audit ORDER BY id DESC LIMIT 300').all();
  return json({ ok: true, entries: rs.results || [] });
}

/* ---------- router ---------- */
export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const url = new URL(req.url);
    const path = url.pathname;
    if (req.method === 'GET' && (path === '/' || path === '/v1/ping')) return json({ ok: true, app: 'withdrawal-tracker-members', v: 1 });
    if (!env.DB) return fail(500, 'db_not_bound');

    try {
      await init(env.DB);
      const adminUserMatch = /^\/v1\/admin\/users\/([^/]+)(\/data)?$/.exec(path);

      if (path === '/v1/config' && req.method === 'GET') return await publicConfig(env);
      if (path === '/v1/register' && req.method === 'POST') return await register(env, await readBody(req), req);
      if (path === '/v1/login' && req.method === 'POST') return await login(env, await readBody(req));

      // ทุกเส้นทางด้านล่างต้องล็อกอิน
      const user = await currentUser(env, req);
      if (!user) return fail(401, 'unauthorized');

      if (path === '/v1/logout' && req.method === 'POST') return await logout(env, user, req);
      if (path === '/v1/me' && req.method === 'GET') return json({ ok: true, user });
      if (path === '/v1/change-password' && req.method === 'POST') return await changePassword(env, user, await readBody(req));
      if (path === '/v1/data' && req.method === 'GET') return await getData(env, user);
      if (path === '/v1/data' && req.method === 'PUT') return await putData(env, user, await readBody(req));
      if (path === '/v1/images' && req.method === 'GET') return await imgList(env, user);
      const imgMatch = /^\/v1\/images\/([^/]+)$/.exec(path);
      if (imgMatch) {
        const iid = imgMatch[1];
        if (!IMG_ID_RE.test(iid)) return fail(400, 'bad_request');
        if (req.method === 'GET') return await imgGet(env, user, iid);
        if (req.method === 'PUT') return await imgPut(env, user, iid, await readBody(req));
        if (req.method === 'DELETE') return await imgDelete(env, user, iid);
      }

      if (path.startsWith('/v1/admin/')) {
        if (!requireAdmin(user)) return fail(403, 'admin_only');
        if (path === '/v1/admin/users' && req.method === 'GET') return await adminListUsers(env);
        if (path === '/v1/admin/users' && req.method === 'POST') return await adminCreateUser(env, user, await readBody(req));
        if (path === '/v1/admin/audit' && req.method === 'GET') return await adminAudit(env);
        if (path === '/v1/admin/audit' && req.method === 'DELETE') return await adminClearAudit(env, user);
        if (path === '/v1/admin/config' && req.method === 'PUT') return await adminSetConfig(env, user, await readBody(req));
        if (adminUserMatch) {
          const id = adminUserMatch[1], isData = !!adminUserMatch[2];
          if (isData && req.method === 'GET') return await adminGetUserData(env, id);
          if (isData && req.method === 'PUT') return await adminPutUserData(env, user, id, await readBody(req));
          if (!isData && req.method === 'PATCH') return await adminPatchUser(env, user, id, await readBody(req));
          if (!isData && req.method === 'DELETE') return await adminDeleteUser(env, user, id);
        }
      }
      return fail(404, 'not_found');
    } catch (e) {
      if (e && e.message === 'too_large') return fail(413, 'too_large');
      if (e && e.message === 'bad_json') return fail(400, 'bad_json');
      return fail(500, 'server_error');
    }
  },
};
