// ʻOhana reminders: a Cloudflare Worker that sends Web Push notifications to the ʻOhana app.
// - Cron (every 10 min): reads household data from the Google Apps Script sync, works out what's due, notifies.
// - Needs one KV namespace bound as REM. No secrets to paste: VAPID keys are made on first use and stored in KV;
//   the household key is learned (and checked against the sync script) when a phone turns reminders on.

const SYNC_URL = 'https://script.google.com/macros/s/AKfycbyx3Ldex2SVL-hmkpIciNKELyR9pG4iNw2iZT20jcakjMDGH-HyHRQRsv0zMZVdoDJx/exec';
const APP_URL = 'https://lewisdiwinslio.github.io/ohana-planner/';
const PEOPLE = ['Daynhi', 'Eisha'];
const DOGS = ['Nani', 'Chully'];
const TZ_OFFSET_MIN = -600; // Hawaiʻi: UTC-10, no daylight saving
const DEFAULT_TIME = { Morning: '08:00', Midday: '12:00', Afternoon: '15:00', Evening: '18:00', Bedtime: '21:00', 'Any time': '09:00' };
const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const PLAN_LEAD_MIN = 30;      // remind this long before a plan starts
const FOLLOWUP_MIN = 60;       // second nudge for medication still not done
const WINDOW_MIN = 120;        // don't send reminders more than this late

const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' };
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', ...CORS } });

/* ---------- bytes ---------- */
const enc = new TextEncoder();
export const b64u = buf => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
export const ub64 = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}
async function hmac(secret, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
async function sha(s) { return b64u(await crypto.subtle.digest('SHA-256', enc.encode(s))).slice(0, 24); }

/* ---------- Web Push (RFC 8291 aes128gcm + RFC 8292 VAPID) ---------- */
export async function encryptPayload(sub, payload) {
  const uaPub = ub64(sub.keys.p256dh), auth = ub64(sub.keys.auth);
  const local = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', local.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, local.privateKey, 256));
  const ikm = await hkdf(auth, shared, concat(enc.encode('WebPush: info\0'), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, concat(enc.encode(payload), new Uint8Array([2]))));
  const rs = new Uint8Array(4); new DataView(rs.buffer).setUint32(0, 4096);
  return concat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}
async function vapid(env) {
  let v = await env.REM.get('vapid', 'json');
  if (!v) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    v = { jwk: await crypto.subtle.exportKey('jwk', kp.privateKey), pub: b64u(await crypto.subtle.exportKey('raw', kp.publicKey)) };
    await env.REM.put('vapid', JSON.stringify(v));
  }
  return v;
}
export async function vapidHeader(v, endpoint) {
  const aud = new URL(endpoint).origin;
  const h = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const c = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: APP_URL })));
  const key = await crypto.subtle.importKey('jwk', v.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = b64u(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(h + '.' + c)));
  return `vapid t=${h}.${c}.${sig}, k=${v.pub}`;
}
async function sendPush(env, sub, data) {
  const v = await vapid(env);
  const body = await encryptPayload(sub, JSON.stringify(data));
  const r = await fetch(sub.endpoint, { method: 'POST', body, headers: {
    Authorization: await vapidHeader(v, sub.endpoint), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '3600', Urgency: 'high' } });
  return r.status;
}
async function subsFor(env, people) {
  const out = []; let cursor;
  do {
    const l = await env.REM.list({ prefix: 'sub:', cursor }); cursor = l.list_complete ? null : l.cursor;
    for (const k of l.keys) { const s = await env.REM.get(k.name, 'json'); if (s && people.includes(s.person)) out.push({ key: k.name, ...s }); }
  } while (cursor);
  return out;
}
async function notify(env, people, data) {
  let sent = 0;
  for (const s of await subsFor(env, people)) {
    const payload = { ...data, api: env.SELF_URL || '' };
    if (data.done) payload.done = { ...data.done, person: s.person };
    const st = await sendPush(env, s.sub, payload);
    if (st === 404 || st === 410) await env.REM.delete(s.key); else if (st < 300) sent++;
  }
  return sent;
}

/* ---------- household data (same rules as the app) ---------- */
async function syncCall(key, items = [], since = 0) {
  const r = await fetch(SYNC_URL, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify({ key, since, items }) });
  return r.json();
}
const z = n => String(n).padStart(2, '0');
const ymd = d => d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate());
const parse = s => { const [a, b, c] = s.split('-').map(Number); return new Date(a, b - 1, c); };
const list = v => Array.isArray(v) ? v : String(v || '').split(',').map(s => s.trim()).filter(Boolean);
const mondayOf = d => { const x = new Date(d.getFullYear(), d.getMonth(), d.getDate()); x.setDate(x.getDate() - ((x.getDay() + 6) % 7)); return x; };
const mins = hm => { const [h, m] = hm.split(':').map(Number); return h * 60 + m; };
const clock = hm => { let [h, m] = hm.split(':').map(Number); const ap = h >= 12 ? 'PM' : 'AM'; h = h % 12 || 12; return `${h}:${z(m)} ${ap}`; };
export function hawaiiNow(ms = Date.now()) {
  const d = new Date(ms + TZ_OFFSET_MIN * 60000);
  return { date: `${d.getUTCFullYear()}-${z(d.getUTCMonth() + 1)}-${z(d.getUTCDate())}`, min: d.getUTCHours() * 60 + d.getUTCMinutes() };
}
function norm(t) {
  const n = { ...t };
  n.for = t.for || (t.dogs && t.dogs !== 'Both' ? t.dogs : 'Both dogs');
  n.kind = t.kind || (/walk/i.test(t.title) ? 'Walk' : /breakfast|dinner|feed/i.test(t.title) ? 'Feeding' : /flea|heartworm|med|pill/i.test(t.title) ? 'Medication' : 'Other');
  n.times = list(t.times || t.when || 'Any time'); if (!n.times.length) n.times = ['Any time'];
  n.weekdays = list(t.weekdays || t.weekday);
  if (n.freq === 'Weekly') n.freq = 'Certain weekdays';
  return n;
}
function dueOn(t, d) {
  if (t.start && d < t.start) return false; if (t.end && d > t.end) return false;
  const x = parse(d);
  switch (t.freq) {
    case 'Daily': return true;
    case 'Certain weekdays': return t.weekdays.includes(WEEKDAYS[x.getDay()]);
    case 'Monthly': return x.getDate() === Number(t.monthday || 1);
    case 'Once': return t.date === d;
  } return false;
}
function occursOn(a, d) {
  if (!a.date || d < a.date) return false;
  const x = parse(d), s0 = parse(a.date);
  if (a.repeat === 'Weekly' || a.repeat === 'Every 2 weeks') {
    if (a.until && d > a.until) return false;
    const days = list(a.weekdays); if (!(days.length ? days : [WEEKDAYS[s0.getDay()]]).includes(WEEKDAYS[x.getDay()])) return false;
    if (a.repeat === 'Every 2 weeks') { const wk = Math.round((mondayOf(x) - mondayOf(s0)) / (7 * 864e5)); if (wk % 2) return false; }
    return true;
  }
  if (a.repeat === 'Monthly') { if (a.until && d > a.until) return false; return x.getDate() === s0.getDate(); }
  return d <= (a.endDate || a.date);
}
function awayOn(items, d) {
  const p = items.filter(i => i.type === 'away' && i.from <= d && d <= (i.to || i.from)).map(i => i.person);
  items.filter(i => i.type === 'activity' && i.overnight === 'Yes' && occursOn(i, d)).forEach(a => list(a.who).forEach(w => { if (PEOPLE.includes(w)) p.push(w); }));
  return [...new Set(p)];
}
function targetsFor(t, away) {
  const home = PEOPLE.filter(p => !away.includes(p));
  if (PEOPLE.includes(t.for)) return [t.for];
  if (t.who && t.who !== 'Either') return away.includes(t.who) ? home : [t.who];
  return home;
}
const forTxt = f => f === 'Both dogs' ? DOGS.join(' & ') : f;

// Work out what to send right now. `sent` is a Set of keys already sent; returns [{key, people, data}].
export function dueNotifications(items, now, sent, secret) {
  const live = items.filter(i => !i.deleted);
  const byId = Object.fromEntries(live.map(i => [i.id, i]));
  const d = now.date, away = awayOn(live, d), out = [];
  for (const raw of live.filter(i => i.type === 'dogtask')) {
    const t = norm(raw); if (!dueOn(t, d)) continue;
    for (const time of t.times) {
      const multi = t.times.length > 1, lid = 'log_' + t.id + '_' + d + (multi ? '_' + time : '');
      if (byId[lid]) continue; // already checked off
      const at = (!multi && t.at) || DEFAULT_TIME[time] || '09:00', due = mins(at), late = now.min - due;
      const people = targetsFor(t, away); if (!people.length) continue;
      const body = [forTxt(t.for), t.details].filter(Boolean).join(', ');
      const done = { lid, taskId: t.id, date: d, time };
      if (late >= 0 && late < WINDOW_MIN && !sent.has('n:' + lid))
        out.push({ key: 'n:' + lid, people, data: { title: t.title, body: body || 'Due now', tag: lid, done } });
      else if (t.kind === 'Medication' && late >= FOLLOWUP_MIN && late < FOLLOWUP_MIN + WINDOW_MIN && sent.has('n:' + lid) && !sent.has('f:' + lid))
        out.push({ key: 'f:' + lid, people, data: { title: t.title + ' still not done', body: body || 'Medication reminder', tag: lid, done } });
    }
  }
  for (const a of live.filter(i => i.type === 'activity' && i.start)) {
    if (!occursOn(a, d)) continue;
    const multiDay = a.endDate && a.endDate !== a.date && (!a.repeat || a.repeat === 'Once');
    if (multiDay && d !== a.date) continue;
    const lead = mins(a.start) - now.min, k = 'p:' + a.id + '_' + d;
    if (lead > PLAN_LEAD_MIN || lead < -10 || sent.has(k)) continue;
    let people = list(a.who).filter(w => PEOPLE.includes(w)); if (!people.length) people = PEOPLE.filter(p => !away.includes(p));
    out.push({ key: k, people, data: { title: `${a.title} at ${clock(a.start)}`, body: a.place || (lead > 0 ? `In ${lead} minutes` : 'Starting now'), tag: k } });
  }
  return out;
}

async function runReminders(env) {
  env.SELF_URL = env.SELF_URL || await env.REM.get('self') || '';
  const hkey = await env.REM.get('hkey'); if (!hkey) return { skipped: 'no household key yet' };
  const res = await syncCall(hkey); if (res.error) return { error: res.error };
  const now = hawaiiNow(), secret = await env.REM.get('secret');
  const sentList = await env.REM.list({ prefix: 'sent:' + now.date + ':' });
  const sent = new Set(sentList.keys.map(k => k.name.slice(('sent:' + now.date + ':').length)));
  const todo = dueNotifications(res.items || [], now, sent);
  let n = 0;
  for (const x of todo) {
    if (x.data.done) x.data.done.sig = await hmac(secret, x.data.done.lid);
    n += await notify(env, x.people, x.data);
    await env.REM.put('sent:' + now.date + ':' + x.key, '1', { expirationTtl: 3 * 86400 });
  }
  return { checked: (res.items || []).length, sent: n, due: todo.length };
}

async function ensureSecret(env) { let s = await env.REM.get('secret'); if (!s) { s = b64u(crypto.getRandomValues(new Uint8Array(24))); await env.REM.put('secret', s); } return s; }
async function checkKey(env, key) {
  if (!key) return false;
  const known = await env.REM.get('hkey'); if (known && known === key) return true;
  const r = await syncCall(key, [], Date.now() + 1e12).catch(() => ({ error: 'unreachable' }));
  if (r && !r.error) { await env.REM.put('hkey', key); return true; }
  return false;
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const url = new URL(req.url); env.SELF_URL = url.origin;
    if ((await env.REM.get('self')) !== url.origin) await env.REM.put('self', url.origin);
    await ensureSecret(env);
    try {
      if (url.pathname === '/vapid') return json({ key: (await vapid(env)).pub });
      if (req.method !== 'POST') return json({ ok: true, app: 'ʻOhana reminders' });
      const b = await req.json().catch(() => ({}));
      if (url.pathname === '/subscribe') {
        if (!(await checkKey(env, b.key))) return json({ error: 'wrong key' }, 403);
        if (!PEOPLE.includes(b.person) || !b.sub || !b.sub.endpoint || !b.sub.keys) return json({ error: 'bad request' }, 400);
        await env.REM.put('sub:' + await sha(b.sub.endpoint), JSON.stringify({ person: b.person, sub: b.sub, at: Date.now() }));
        return json({ ok: true });
      }
      if (url.pathname === '/unsubscribe') { if (b.endpoint) await env.REM.delete('sub:' + await sha(b.endpoint)); return json({ ok: true }); }
      if (url.pathname === '/test') {
        if (!(await checkKey(env, b.key))) return json({ error: 'wrong key' }, 403);
        const n = await notify(env, [b.person], { title: 'ʻOhana reminders are on', body: `This is how reminders will look on ${b.person}'s phone.`, tag: 'test' });
        return json({ ok: true, sent: n });
      }
      if (url.pathname === '/done') {
        const d = b; if (!d.lid || !d.sig || d.sig !== await hmac(await env.REM.get('secret'), d.lid)) return json({ error: 'bad signature' }, 403);
        const hkey = await env.REM.get('hkey');
        const now = Date.now();
        const r = await syncCall(hkey, [{ id: d.lid, type: 'doglog', taskId: d.taskId, date: d.date, time: d.time, by: d.person || 'Reminder', at: now, updatedAt: now }], now + 1e12);
        return json(r.error ? { error: r.error } : { ok: true });
      }
      if (url.pathname === '/run') { if (!(await checkKey(env, b.key))) return json({ error: 'wrong key' }, 403); return json(await runReminders(env)); }
      return json({ error: 'not found' }, 404);
    } catch (e) { return json({ error: String(e && e.message || e) }, 500); }
  },
  async scheduled(evt, env, ctx) { await ensureSecret(env); ctx.waitUntil(runReminders(env)); },
};
