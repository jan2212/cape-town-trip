// Key server and live location store for the trip site. No secrets live in this file.
//
// Script Properties (Project Settings → Script properties):
//   CLIENT_ID  OAuth client ID (ends in .apps.googleusercontent.com)
//   SITE_KEY   output of `node tools/site-key.mjs`
//   PEOPLE     who may sign in, as email=person pairs, e.g. a@example.com=anna,b@example.com=ben
//              (the person ids must match "people" in trip.json)
//
// Deploy → New deployment → Web app · Execute as: Me · Who has access: Anyone.

const ISSUERS = ['accounts.google.com', 'https://accounts.google.com'];
const props_ = () => PropertiesService.getScriptProperties();

function doGet() { return ContentService.createTextOutput('Trip key server is running.'); }

function doPost(e) {
  let out;
  try {
    const body = JSON.parse(e.postData.contents);
    const actions = { key: signIn_, 'loc-put': locPut_, 'loc-get': locGet_, 'loc-clear': locClear_ };
    out = Object.prototype.hasOwnProperty.call(actions, body.action) ? actions[body.action](body) : { ok: false, error: 'bad-action' };
  } catch (err) {
    console.error(err);
    out = { ok: false, error: 'bad-request' };
  }
  return ContentService.createTextOutput(JSON.stringify(out)).setMimeType(ContentService.MimeType.JSON);
}

function people_() {
  const map = {};
  String(props_().getProperty('PEOPLE') || '').split(',').forEach((pair) => {
    const [email, person] = pair.split('=').map((s) => (s || '').trim().toLowerCase());
    if (email && /^[a-z0-9-]+$/.test(person)) map[email] = person;
  });
  return map;
}

// ---------------------------------------------------------------- sign-in
function signIn_(body) {
  const clientId = props_().getProperty('CLIENT_ID');
  const siteKey = props_().getProperty('SITE_KEY');
  const people = people_();
  if (!clientId || !siteKey || !Object.keys(people).length) return { ok: false, error: 'not-configured' };

  // Google checks the signature; we check the token was issued for this site and is still valid.
  const res = UrlFetchApp.fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(String(body.credential || '')), { muteHttpExceptions: true });
  if (res.getResponseCode() !== 200) return { ok: false, error: 'bad-token' };
  const info = JSON.parse(res.getContentText());
  if (info.aud !== clientId || ISSUERS.indexOf(info.iss) < 0 || String(info.email_verified) !== 'true') return { ok: false, error: 'bad-token' };
  if (Number(info.exp) * 1000 < Date.now()) return { ok: false, error: 'expired' };

  const email = String(info.email || '').toLowerCase();
  const person = people[email];
  if (!person) { console.log('Denied: ' + email); return { ok: false, error: 'not-allowed', email: email }; }
  return { ok: true, key: siteKey, person: person, token: personToken_(person) };
}

// Each person gets their own token, so nobody can post a location as someone else.
// LOC_SECRET is created on first use and never leaves this script.
function personToken_(person) {
  let secret = props_().getProperty('LOC_SECRET');
  if (!secret) {
    const lock = LockService.getScriptLock(); lock.waitLock(10000);
    try {
      secret = props_().getProperty('LOC_SECRET');
      if (!secret) { secret = Utilities.getUuid() + Utilities.getUuid(); props_().setProperty('LOC_SECRET', secret); }
    } finally { lock.releaseLock(); }
  }
  return Utilities.base64Encode(Utilities.computeHmacSha256Signature('person:' + person, secret));
}
function who_(body) {
  const person = String(body.person || '');
  const current = Object.values(people_()).indexOf(person) >= 0; // removed from PEOPLE = no more access
  return current && body.token && body.token === personToken_(person) ? person : null;
}

// ---------------------------------------------------------------- live location
// LOC_LAST_<person> holds the latest point, LOC_T_<person> that person's trail for today only.
const TRAIL_KM = 0.15;
const TRAIL_MAX_CHARS = 8000; // Script Properties allow about 9 KB per value
const today_ = (ts) => Utilities.formatDate(new Date(ts), 'Africa/Johannesburg', 'yyyy-MM-dd');

function km_(a, b) {
  const r = Math.PI / 180;
  const x = Math.sin((b[0] - a[0]) * r / 2) ** 2 + Math.cos(a[0] * r) * Math.cos(b[0] * r) * Math.sin((b[1] - a[1]) * r / 2) ** 2;
  return 12742 * Math.asin(Math.sqrt(x));
}

function locPut_(body) {
  const person = who_(body);
  if (!person) return { ok: false, error: 'not-allowed' };
  const now = Date.now();
  const points = (Array.isArray(body.points) ? body.points : []).slice(-100)
    .map((p) => ({ lat: Number(p.lat), lng: Number(p.lng), acc: Math.round(Number(p.acc) || 0), ts: Math.round(Number(p.ts)) }))
    .filter((p) => Math.abs(p.lat) <= 90 && Math.abs(p.lng) <= 180 && p.ts > now - 2 * 864e5 && p.ts < now + 6e5)
    .sort((a, b) => a.ts - b.ts);
  if (!points.length) return { ok: true, saved: 0 };
  const lock = LockService.getScriptLock(); lock.waitLock(10000);
  try {
    let last = JSON.parse(props_().getProperty('LOC_LAST_' + person) || 'null');
    const day = today_(now);
    let trail = JSON.parse(props_().getProperty('LOC_T_' + person) || 'null');
    if (!trail || trail.day !== day) trail = { day: day, pts: [] };
    points.forEach((p) => {
      if (!last || p.ts >= last.ts) last = p;
      if (today_(p.ts) !== day) return;
      const pt = [Math.round(p.lat * 1e4) / 1e4, Math.round(p.lng * 1e4) / 1e4];
      const prev = trail.pts[trail.pts.length - 1];
      if (!prev || km_(prev, pt) >= TRAIL_KM) trail.pts.push(pt);
    });
    while (JSON.stringify(trail).length > TRAIL_MAX_CHARS) trail.pts.shift();
    props_().setProperties({ ['LOC_LAST_' + person]: JSON.stringify(last), ['LOC_T_' + person]: JSON.stringify(trail) });
  } finally { lock.releaseLock(); }
  return { ok: true, saved: points.length };
}

function locGet_(body) {
  if (!who_(body)) return { ok: false, error: 'not-allowed' };
  const all = props_().getProperties();
  const day = today_(Date.now());
  const out = {};
  Object.values(people_()).forEach((p) => {
    if (!all['LOC_LAST_' + p]) return;
    const trail = JSON.parse(all['LOC_T_' + p] || 'null');
    out[p] = { last: JSON.parse(all['LOC_LAST_' + p]), trail: trail && trail.day === day ? trail.pts : [] };
  });
  return { ok: true, people: out };
}

// "Stop sharing" removes that person's position straight away.
function locClear_(body) {
  const person = who_(body);
  if (!person) return { ok: false, error: 'not-allowed' };
  ['LOC_LAST_', 'LOC_T_'].forEach((k) => props_().deleteProperty(k + person));
  return { ok: true };
}

// After the trip: select this function in the editor and press Run to delete every location.
function clearLocations() {
  Object.keys(props_().getProperties()).filter((k) => /^LOC_(LAST|T)_/.test(k)).forEach((k) => props_().deleteProperty(k));
}
