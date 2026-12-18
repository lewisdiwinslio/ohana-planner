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
async function subsWhere(env, prefix, keep) {
  const out = []; let cursor;
  do {
    const l = await env.REM.list({ prefix, cursor }); cursor = l.list_complete ? null : l.cursor;
    for (const k of l.keys) { const s = await env.REM.get(k.name, 'json'); if (s && keep(s)) out.push({ key: k.name, ...s }); }
  } while (cursor);
  return out;
}
const subsFor = (env, people) => subsWhere(env, 'sub:', s => people.includes(s.person));
async function pushTo(env, subs, data) {
  let sent = 0;
  for (const s of subs) {
    const st = await sendPush(env, s.sub, data).catch(() => 0);
    if (st === 404 || st === 410) await env.REM.delete(s.key); else if (st && st < 300) sent++;
  }
  return sent;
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
// same repeat rules as the app
export function repeatsOn(t, d) {
  const x = parse(d), wd = list(t.weekdays || t.weekday), lastDay = new Date(x.getFullYear(), x.getMonth() + 1, 0).getDate();
  switch (t.freq) {
    case 'Daily': return true;
    case 'Certain weekdays': case 'Weekly': return wd.includes(WEEKDAYS[x.getDay()]);
    case 'Monthly': return x.getDate() === Math.min(Number(t.monthday || 1), lastDay);
    case 'Every few weeks': { if (!t.date || d < t.date) return false; const days = Math.round((x - parse(t.date)) / 864e5); return days % (7 * Math.max(1, Number(t.every) || 1)) === 0; }
    case 'Every few months': { if (!t.date || d < t.date) return false; const a = parse(t.date), m = (x.getFullYear() - a.getFullYear()) * 12 + x.getMonth() - a.getMonth(); return m % Math.max(1, Number(t.every) || 1) === 0 && x.getDate() === Math.min(a.getDate(), lastDay); }
    case 'Yearly': { if (!t.date) return false; const a = parse(t.date); return x.getMonth() === a.getMonth() && x.getDate() === a.getDate() && d >= t.date; }
    case 'Once': return t.date === d;
  } return false;
}
function dueOn(t, d) {
  if (t.start && d < t.start && !(t.date && ['Every few weeks', 'Every few months', 'Yearly'].includes(t.freq))) return false; if (t.end && d > t.end) return false;
  return repeatsOn(t, d);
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

const niceDate = d => parse(d).toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' });
const daysBetween = (a, b) => Math.round((parse(b) - parse(a)) / 864e5);
// bills (9 AM, three days before and on the day, and daily while overdue), dates (9 AM on the reminder day and the day), Ekādaśī meals (4 PM the day before)
export function householdDue(items, now, sent, fasts) {
  const live = items.filter(i => !i.deleted), byId = Object.fromEntries(live.map(i => [i.id, i])), out = [], d = now.date;
  const away = awayOn(live, d), home = PEOPLE.filter(p => !away.includes(p)), both = home.length ? home : PEOPLE;
  if (now.min >= 9 * 60 && now.min < 9 * 60 + 60) {
    for (const b of live.filter(i => i.type === 'bill' && i.autopay !== 'Yes')) {
      for (let i = -14; i <= 3; i++) {
        const due = ymd(new Date(parse(d).getTime() + i * 864e5)); if (!repeatsOn(b, due) || (b.freq === 'Monthly' && b.start && due < b.start) || byId['paid_' + b.id + '_' + due]) continue;
        if (!(i === 3 || i === 0 || (i < 0 && i >= -7))) continue;
        const k = 'b:' + b.id + ':' + due + ':' + d; if (sent.has(k)) continue;
        const people = b.payer && b.payer !== 'Either' ? [b.payer] : PEOPLE;
        const num = parseFloat(String(b.amount || '').replace(/[^0-9.]/g, '')), amt = isNaN(num) ? '' : ' ($' + num.toFixed(num % 1 ? 2 : 0) + ')';
        out.push({ key: k, people, data: { title: i < 0 ? `${b.title} is overdue` : i === 0 ? `${b.title} is due today` : `${b.title} is due in 3 days`, body: `Due ${niceDate(due)}${amt}. Tick it in ʻOhana when it's paid.`, tag: 'bill-' + b.id } });
      }
    }
    for (const a of live.filter(i => i.type === 'anniv' && i.date)) {
      const x = parse(a.date); let n = new Date(parse(d).getFullYear(), x.getMonth(), x.getDate()); if (a.yearly !== 'Yes') n = x; else if (ymd(n) < d) n = new Date(parse(d).getFullYear() + 1, x.getMonth(), x.getDate());
      const on = ymd(n), until = daysBetween(d, on), r = Number(a.remind) || 0;
      if (!(until === 0 || (r > 0 && until === r))) continue;
      const k = 'a:' + a.id + ':' + on + ':' + until; if (sent.has(k)) continue;
      const people = PEOPLE.filter(p => !(a.kind === 'Birthday' && new RegExp('\\b' + p + '\\b', 'i').test(a.title)));
      out.push({ key: k, people, data: { title: until === 0 ? `Today: ${a.title}` : `${a.title} in ${until} day${until > 1 ? 's' : ''}`, body: until === 0 ? (a.kind === 'Birthday' ? 'Happy birthday!' : a.kind === 'Anniversary' ? 'Happy anniversary!' : 'A day to remember.') : `On ${niceDate(on)}.`, tag: 'date-' + a.id } });
    }
  }
  if (now.min >= 9 * 60 && now.min < 10 * 60) for (const v of live.filter(i => i.type === 'vax' && i.due)) {
    const until = daysBetween(d, v.due); if (!(until === 14 || until === 0 || until === -7)) continue;
    const k = 'v:' + v.id + ':' + v.due + ':' + until; if (sent.has(k)) continue;
    out.push({ key: k, people: both, data: { title: until < 0 ? `${v.dog}: ${v.name} is overdue` : until === 0 ? `${v.dog}: ${v.name} is due today` : `${v.dog}: ${v.name} due in 2 weeks`, body: `Due ${niceDate(v.due)}. Book it, then update the date in ʻOhana.`, tag: 'vax-' + v.id, url: '#dogs' } });
  }
  // Sunday 6 PM: the week ahead (Monday to Sunday)
  if (parse(d).getDay() === 0 && now.min >= 18 * 60 && now.min < 19 * 60 && !sent.has('wk:' + d)) {
    const lines = [];
    for (let i = 1; i <= 7; i++) {
      const day = ymd(new Date(parse(d).getTime() + i * 864e5)), dn = parse(day).toLocaleDateString('en-US', { weekday: 'short' }), bits = [];
      if (fasts && fasts[day]) bits.push(fasts[day] + ' Ekādaśī');
      const aw = awayOn(live, day), prevAw = i === 1 ? awayOn(live, d) : awayOn(live, ymd(new Date(parse(day).getTime() - 864e5)));
      aw.filter(p => !prevAw.includes(p)).forEach(p => bits.push(p + ' away'));
      if (aw.length >= 2 && !(prevAw.length >= 2)) bits.push('dogs need a sitter');
      live.filter(a => a.type === 'activity' && occursOn(a, day) && (!a.endDate || a.date === day || (a.repeat || 'Once') !== 'Once')).sort((a, b) => String(a.start || '99').localeCompare(b.start || '99')).forEach(a => bits.push(a.title + (a.start ? ' ' + clock(a.start).replace(':00', '') : '')));
      live.filter(b => b.type === 'bill' && repeatsOn(b, day) && !byId['paid_' + b.id + '_' + day]).forEach(b => bits.push(b.title + (b.autopay === 'Yes' ? ' (autopay)' : ' due')));
      live.filter(a => a.type === 'anniv' && a.date && (a.yearly === 'Yes' ? a.date.slice(5) === day.slice(5) : a.date === day)).forEach(a => bits.push(a.title));
      live.filter(v => v.type === 'vax' && v.due === day).forEach(v => bits.push(`${v.dog} ${v.name}`));
      if (bits.length) lines.push(dn + ': ' + bits.join(', '));
    }
    out.push({ key: 'wk:' + d, people: PEOPLE, data: { title: 'Your week ahead', body: lines.length ? lines.join('\n') : 'Nothing special on the calendar this week.', tag: 'week-' + d, url: '#away' } });
  }
  const tomorrow = ymd(new Date(parse(d).getTime() + 864e5));
  if (fasts && fasts[tomorrow] && now.min >= 16 * 60 && now.min < 17 * 60) {
    const k = 'ek:' + tomorrow;
    if (!sent.has(k)) {
      const planned = ['Breakfast', 'Lunch', 'Dinner'].filter(s => byId['meal_' + tomorrow + '_' + s] && !byId['meal_' + tomorrow + '_' + s].deleted && byId['meal_' + tomorrow + '_' + s].text);
      out.push({ key: k, people: both, data: { title: `${fasts[tomorrow]} Ekādaśī is tomorrow`, body: planned.length === 3 ? 'Meals are planned. Make sure they\'re grain-free.' : 'Plan grain-free meals for tomorrow in ʻOhana.', tag: 'ek-' + tomorrow } });
    }
  }
  return out;
}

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
  const cache = (await env.REM.get('cache:ohana', 'json')) || { since: 0, items: {} };
  const res = await syncCall(hkey, [], cache.since ? cache.since - 60000 : 0); if (res.error) return { error: res.error };
  for (const it of res.items || []) cache.items[it.id] = it;
  cache.since = res.serverTime;
  await env.REM.put('cache:ohana', JSON.stringify(cache));
  res.items = Object.values(cache.items);
  const now = hawaiiNow(), secret = await env.REM.get('secret');
  const sentList = await env.REM.list({ prefix: 'sent:' + now.date + ':' });
  const sent = new Set(sentList.keys.map(k => k.name.slice(('sent:' + now.date + ':').length)));
  let fasts = null;
  try { const pj = await (await fetch(PJ_DATA)).json(); fasts = {}; (pj.days || []).forEach(x => (x.e || []).forEach(e => { if (e.k === 'fast') fasts[x.d] = e.t; })); } catch (e) {}
  const todo = [...dueNotifications(res.items || [], now, sent), ...householdDue(res.items || [], now, sent, fasts)];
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


/* ======================================================================
   Other apps on the same service: hilo-panjika (pj:) and Aloha ʻĪlio (al:)
   Anyone can opt in from the app; each subscription keeps its own choices.
   ====================================================================== */
const PJ_DATA = 'https://lewisdiwinslio.github.io/hilo-panjika/data/hilo.json';
const PJ_APP = 'https://lewisdiwinslio.github.io/hilo-panjika/';
const AL_DATA = 'https://script.google.com/macros/s/AKfycbySBr33UPnoy-7VDKZb3mqH4psjYYFgnig3duWLYoFYyAJ7jQSJZ4-ut1cCaKKPLMI_YQ/exec';
const AL_APP = 'https://lewisdiwinslio.github.io/aloha-ilio-adopt/';
const AL_NAME = 'Aloha ʻĪlio Rescue';

const addDay = (d, n) => { const x = parse(d); x.setDate(x.getDate() + n); return ymd(x); };
const hm = t => { const m = String(t || '').match(/(\d{1,2}):(\d{2})/); return m ? m[1].padStart(2, '0') + ':' + m[2] : null; };
async function once(env, key, ttlDays = 4) { const k = 'sent:' + key; if (await env.REM.get(k)) return false; await env.REM.put(k, '1', { expirationTtl: ttlDays * 86400 }); return true; }

// --- hilo-panjika: Ekādaśī tomorrow (6 PM), morning of the fast (sunrise), break-fast window opening
export function panjikaDue(days, now) {
  const by = Object.fromEntries(days.map(x => [x.d, x])), out = [];
  const fastOf = x => x && (x.e || []).find(e => e.k === 'fast');
  const brkAfter = d => { for (let i = 1; i <= 2; i++) { const x = by[addDay(d, i)]; const b = x && (x.e || []).find(e => e.k === 'brk'); if (b) return { day: x.d, win: b.t }; } return null; };
  const win = w => { const [a, b] = String(w).split('-'); return { a: hm(a), b: hm(b) }; };
  const nice = t => clock(t);
  const today = by[now.date], tomorrow = by[addDay(now.date, 1)];
  const ft = fastOf(tomorrow);
  if (ft && now.min >= 18 * 60 && now.min < 22 * 60) {
    const b = brkAfter(tomorrow.d), w = b && win(b.win);
    out.push({ key: 'pj:eve:' + tomorrow.d, pref: 'eve', data: { title: `${ft.t} Ekādaśī is tomorrow`, body: `Fast from sunrise (${nice(tomorrow.r)}).` + (w && w.a ? ` Break fast the next morning, ${nice(w.a)}–${nice(w.b)}.` : ''), tag: 'pj-eve-' + tomorrow.d, url: PJ_APP } });
  }
  const f = fastOf(today);
  if (f && today.r && now.min >= mins(today.r) && now.min < mins(today.r) + 180) {
    const b = brkAfter(today.d), w = b && win(b.win);
    out.push({ key: 'pj:morn:' + today.d, pref: 'morn', data: { title: `Today is ${f.t} Ekādaśī`, body: w && w.a ? `Break fast tomorrow, ${nice(w.a)}–${nice(w.b)}.` : 'A fasting day.', tag: 'pj-morn-' + today.d, url: PJ_APP } });
  }
  const bk = today && (today.e || []).find(e => e.k === 'brk');
  if (bk) { const w = win(bk.t); if (w.a && w.b && now.min >= mins(w.a) && now.min < mins(w.b)) out.push({ key: 'pj:brk:' + today.d, pref: 'brk', data: { title: 'Time to break the fast', body: `Pāraṇa until ${nice(w.b)} (${nice(w.a)}–${nice(w.b)}).`, tag: 'pj-brk-' + today.d, url: PJ_APP } }); }
  return out;
}
async function runPanjika(env, now) {
  const days = (await (await fetch(PJ_DATA + '?t=' + Date.now())).json()).days || [];
  let n = 0;
  for (const x of panjikaDue(days, now)) {
    if (!(await once(env, x.key))) continue;
    n += await pushTo(env, await subsWhere(env, 'pj:', s => s.prefs && s.prefs[x.pref]), x.data);
  }
  return n;
}

// --- Aloha ʻĪlio: new dogs, adoption events the day before, favorites that go pending or find a home
const alVisible = d => d && d.name && !/adopted|hidden|hold/i.test(d.status || '');
const alDogUrl = d => AL_APP + '#/dog/' + encodeURIComponent(d.id);
export function alohaDue(data, prev, now) {
  const dogs = (data.dogs || []).filter(alVisible), out = [];
  const known = prev.known || null, status = prev.status || {};
  const ids = new Set(dogs.map(d => String(d.id)));
  if (known) {
    const fresh = dogs.filter(d => !known.includes(String(d.id)));
    if (fresh.length === 1) { const d = fresh[0]; out.push({ key: 'al:new:' + d.id, pref: 'newdogs', data: { title: `Meet ${d.name}`, body: d.tagline || `${d.name} just arrived at ${AL_NAME} and is looking for a home.`, tag: 'al-new-' + d.id, url: alDogUrl(d) } }); }
    else if (fresh.length > 1) out.push({ key: 'al:new:' + fresh.map(d => d.id).sort().join(','), pref: 'newdogs', data: { title: `${fresh.length} new dogs to meet`, body: fresh.map(d => d.name).join(', ') + ' just arrived and are looking for homes.', tag: 'al-new', url: AL_APP } });
    for (const d of dogs) { const was = status[d.id]; if (was && !/pending/i.test(was) && /pending/i.test(d.status || '')) out.push({ key: 'al:pend:' + d.id, fav: String(d.id), data: { title: `${d.name} has an adoption pending`, body: 'Someone has applied. Tap to meet other dogs still waiting for a home.', tag: 'al-fav-' + d.id, url: AL_APP } }); }
    const adoptedNews = (data.news || []).filter(n => /adopt/i.test(n.kind || '') || /found a home/i.test(n.title || ''));
    for (const id of known) if (!ids.has(id)) {
      const name = (prev.names || {})[id]; if (!name) continue;
      if (adoptedNews.some(n => String(n.dog || n.title || '').toLowerCase().includes(name.toLowerCase())))
        out.push({ key: 'al:home:' + id, fav: id, data: { title: `${name} found a home!`, body: 'Thank you for caring. Tap to meet other dogs still waiting.', tag: 'al-fav-' + id, url: AL_APP } });
    }
  }
  const tomorrow = addDay(now.date, 1);
  if (now.min >= 9 * 60 && now.min < 12 * 60) for (const e of data.events || []) {
    if (String(e.date || '').slice(0, 10) !== tomorrow || !e.title) continue;
    const when = [e.start, e.end].filter(Boolean).join('–'), where = e.place || e.address || '';
    out.push({ key: 'al:ev:' + tomorrow + ':' + e.title, pref: 'events', data: { title: `Tomorrow: ${e.title}`, body: [when, where].filter(Boolean).join(', ') || 'Adoption event', tag: 'al-ev-' + tomorrow, url: AL_APP + '#/events' } });
  }
  const next = { known: [...ids], status: Object.fromEntries(dogs.map(d => [String(d.id), d.status || ''])), names: { ...(prev.names || {}), ...Object.fromEntries(dogs.map(d => [String(d.id), d.name])) } };
  return { out, next };
}
async function runAloha(env, now) {
  const data = await (await fetch(AL_DATA + '?t=' + Date.now())).json();
  if (!data || !Array.isArray(data.dogs) || !data.dogs.length) return 0; // don't treat a failed load as "all dogs gone"
  const prev = (await env.REM.get('state:al', 'json')) || {};
  const { out, next } = alohaDue(data, prev, now);
  let n = 0;
  for (const x of out) {
    if (!(await once(env, x.key, 30))) continue;
    const subs = await subsWhere(env, 'al:', s => s.prefs && (x.fav ? s.prefs.favs && (s.favs || []).map(String).includes(x.fav) : s.prefs[x.pref]));
    n += await pushTo(env, subs, x.data);
  }
  await env.REM.put('state:al', JSON.stringify(next));
  return n;
}

const APPS = { pj: { name: 'Hilo Pañjikā', prefs: ['eve', 'morn', 'brk'] }, al: { name: AL_NAME, prefs: ['newdogs', 'events', 'favs'] } };
async function appRoute(env, app, action, b) {
  const cfg = APPS[app]; if (!cfg) return json({ error: 'not found' }, 404);
  const ep = b.sub ? b.sub.endpoint : b.endpoint; if (!ep) return json({ error: 'bad request' }, 400);
  const key = app + ':' + await sha(ep);
  if (action === 'subscribe') {
    if (!b.sub.keys) return json({ error: 'bad request' }, 400);
    const prefs = Object.fromEntries(cfg.prefs.map(p => [p, !!(b.prefs || {})[p]]));
    const favs = Array.isArray(b.favs) ? b.favs.map(String).slice(0, 200) : [];
    await env.REM.put(key, JSON.stringify({ sub: b.sub, prefs, favs, at: Date.now() }));
    return json({ ok: true });
  }
  if (action === 'favs') { const s = await env.REM.get(key, 'json'); if (s) { s.favs = (b.favs || []).map(String).slice(0, 200); await env.REM.put(key, JSON.stringify(s)); } return json({ ok: true }); }
  if (action === 'unsubscribe') { await env.REM.delete(key); return json({ ok: true }); }
  if (action === 'test') {
    const s = await env.REM.get(key, 'json'); if (!s) return json({ error: 'not subscribed' }, 404);
    const n = await pushTo(env, [{ key, ...s }], { title: `${cfg.name} notifications are on`, body: 'This is how they will look on this phone.', tag: app + '-test' });
    return json({ ok: true, sent: n });
  }
  return json({ error: 'not found' }, 404);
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
      const m = url.pathname.match(/^\/(pj|al)\/(subscribe|unsubscribe|favs|test)$/); if (m) return appRoute(env, m[1], m[2], b);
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
      if (url.pathname === '/msg') {
        if (!(await checkKey(env, b.key))) return json({ error: 'wrong key' }, 403);
        const to = (Array.isArray(b.to) ? b.to : [b.to]).filter(p => PEOPLE.includes(p)); if (!to.length || !b.text) return json({ error: 'bad request' }, 400);
        const n = await notify(env, to, { title: `Note from ${PEOPLE.includes(b.from) ? b.from : 'ʻOhana'}`, body: String(b.text).slice(0, 300), tag: 'msg-' + Date.now() });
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
  async scheduled(evt, env, ctx) {
    await ensureSecret(env); const now = hawaiiNow();
    ctx.waitUntil(Promise.allSettled([runReminders(env), runPanjika(env, now), runAloha(env, now)]));
  },
};
