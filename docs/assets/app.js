// Cape Town family trip: single-page app. No build step and no framework.
// Trip data arrives encrypted in data/bundle.json (see tools/build.mjs) and is decrypted here.
// This file is public: keep names and trip details in content/trip.json, never in here.

const STORE = { key: 'cpt.key', me: 'cpt.me', prefs: 'cpt.prefs', done: 'cpt.done', loc: 'cpt.loc', queue: 'cpt.queue' };
const load = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } };
const save = (k, v) => localStorage.setItem(k, JSON.stringify(v));
const app = document.getElementById('app');

const state = {
  bundle: null, key: null, trip: null, manifest: {}, model: null,
  urls: new Map(), maps: [],
  me: load(STORE.me, null),         // { person, token } from Google sign-in
  person: '',                       // itinerary filter: '' = everyone
  auth: { googleClientId: '', keyEndpoint: '' },
};
const prefs = load(STORE.prefs, { share: false });

// ---------------------------------------------------------------- time
// The whole trip is in South Africa (UTC+2, no daylight saving), whatever the phone is set to.
// ?now=2026-12-30T09:00 previews the site at that local time; the clock keeps ticking from there.
const SAST = 2 * 36e5;
const MIN = 6e4, HOUR = 36e5, DAY = 864e5;
const nowParam = new URLSearchParams(location.search).get('now');
const shift = nowParam && !Number.isNaN(Date.parse(nowParam + 'Z')) ? Date.parse(nowParam + 'Z') - SAST - Date.now() : 0;
const now = () => Date.now() + shift;
const today = () => new Date(now() + SAST).toISOString().slice(0, 10);
const utc = (date, time) => Date.parse(`${date}T${time}:00Z`) - SAST;
const fmt = (iso, o) => new Date(iso + 'T00:00:00Z').toLocaleDateString('en-GB', { timeZone: 'UTC', ...o });
const fmtDay = (iso) => fmt(iso, { weekday: 'short', day: 'numeric', month: 'short' });
const fmtShort = (iso) => fmt(iso, { day: 'numeric', month: 'short' });
const daysBetween = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / DAY);
const pad = (n) => String(n).padStart(2, '0');
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
function countdown(ms, seconds) {
  if (ms <= 0) return 'now';
  const d = Math.floor(ms / DAY), hh = Math.floor((ms % DAY) / HOUR), mm = Math.floor((ms % HOUR) / MIN);
  const parts = d ? [`${d}d`, `${pad(hh)}h`, `${pad(mm)}m`] : hh ? [`${hh}h`, `${pad(mm)}m`] : [`${mm}m`];
  if (seconds) parts.push(`${pad(Math.floor((ms % MIN) / 1e3))}s`);
  return parts.join(' ');
}
const until = (t, seconds = false) => `<span class="until" data-until="${t}" data-sec="${seconds ? 1 : 0}">${countdown(t - now(), seconds)}</span>`;
function ago(ts) {
  const ms = Date.now() - ts; // real time, even when previewing with ?now=
  if (ms < 2 * MIN) return 'just now';
  if (ms < HOUR) return `${Math.round(ms / MIN)} min ago`;
  if (ms < DAY) return `${Math.round(ms / HOUR)} h ago`;
  return `${Math.round(ms / DAY)} d ago`;
}

// ---------------------------------------------------------------- html
const h = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const img = (path, alt) => (path ? `<img data-file="${h(path)}" alt="${h(alt || '')}">` : '<span class="ph" aria-hidden="true"></span>');
const dot = (s) => `<span class="dot ${h(s)}" aria-hidden="true"></span>`;
const tel = (p) => `tel:${h(p.replace(/[^\d+]/g, ''))}`;
const ext = (url, label, cls = 'btn small secondary') => `<a class="${cls}" href="${h(url)}" target="_blank" rel="noopener">${h(label)}</a>`;
const refPill = (r) => `<span class="ref"><code>${h(r)}</code><button type="button" data-copy="${h(r)}" aria-label="Copy ${h(r)}">⧉</button></span>`;
const chipNo = (n, label) => `<span class="section-chip"><b>${h(n)}</b>${h(label)}</span>`;
const rand = (a) => (a.cost === null ? 'Cost not set' : a.cost === 0 ? 'Free' : `${a.estimate ? 'About ' : ''}R${a.cost}`);
const person = (id) => state.model.people[id];
const avatar = (id) => { const p = person(id); return `<span class="av" style="--c:${h(p.color)}" title="${h(p.name)}">${h(p.name.slice(0, 3))}</span>`; };
const whoLine = (who) => (who.length === state.trip.people.length ? 'Everyone' : who.map((w) => h(person(w).name)).join(', '));
const directions = (p) => `https://www.google.com/maps/dir/?api=1&destination=${p.lat},${p.lng}`;

// ---------------------------------------------------------------- crypto
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
async function deriveRaw(pass, kdf) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64(kdf.salt), iterations: kdf.iter }, base, 256);
}
// The password unlocks the site key, which is the same key Google sign-in hands out.
async function keyFromPassword(typed, b) {
  const raw = await deriveRaw(typed.toLowerCase().replace(/[^a-z0-9]/g, ''), b.kdf);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(b.lock.iv) }, await importKey(raw), b64(b.lock.ct));
}
const importKey = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
async function openBundle(bundle, key) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(bundle.iv) }, key, b64(bundle.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}
function fileURL(path) {
  if (state.urls.has(path)) return state.urls.get(path);
  const p = (async () => {
    const entry = state.manifest[path];
    if (!entry) throw new Error('unknown file');
    const res = await fetch(`data/f/${entry.id}.bin`);
    if (!res.ok) throw new Error('fetch failed');
    const buf = new Uint8Array(await res.arrayBuffer());
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, state.key, buf.slice(12));
    return URL.createObjectURL(new Blob([pt], { type: entry.type }));
  })();
  state.urls.set(path, p);
  p.catch(() => state.urls.delete(path));
  return p;
}
function hydrate(root = document) {
  root.querySelectorAll('img[data-file]:not([src])').forEach(async (el) => {
    try { el.src = await fileURL(el.dataset.file); } catch { el.classList.add('failed'); }
  });
}

// ---------------------------------------------------------------- model
function buildModel(t) {
  const by = (list) => Object.fromEntries(list.map((x) => [x.id, x]));
  const m = { people: by(t.people), places: by(t.places), acts: by(t.activities), days: t.days };
  const everyone = t.people.map((p) => p.id);
  const ev = [];
  t.flights.forEach((f) => {
    ev.push({ kind: 'flight', icon: '🧳', date: f.date, time: f.beThere, sort: f.beThere, title: `Be at ${f.fromName} airport`, sub: `Check-in closes at ${f.closes}`, short: 'Be at the airport', who: everyone });
    ev.push({ kind: 'flight', icon: '✈️', date: f.date, time: f.dep, sort: f.dep, title: `${f.from} → ${f.to} · ${f.number}`, sub: `${f.airline} · lands ${f.arr}`, short: `${f.number} to ${f.toName}`, who: everyone });
  });
  t.stays.forEach((s) => {
    ev.push({ kind: 'stay', icon: '🏨', date: s.checkIn, time: s.checkInTime, sort: s.checkInTime, title: `Check in · ${s.name}`, sub: `From ${s.checkInTime} · ${s.room}`, short: `Check in at ${s.name}`, image: s.image, who: everyone, from: true });
    // On the early-flight day the latest check-out time would only confuse, so it is left off.
    const early = t.flights.some((f) => f.date === s.checkOut && f.dep < s.checkOutTime);
    ev.push({ kind: 'stay', icon: '🔑', date: s.checkOut, time: null, sort: early ? '03:45' : '10:00', title: `Check out · ${s.name}`, sub: early ? 'Before you head to the airport' : `By ${s.checkOutTime}`, short: 'Check out', who: everyone });
  });
  t.plan.forEach((p) => {
    const a = m.acts[p.activity];
    ev.push({ kind: 'activity', id: `${p.date}/${a.id}`, act: a, icon: a.icon, date: p.date, time: p.time, approx: p.approx, tag: p.tag, sort: p.sort, title: a.title, sub: [a.area, rand(a)].filter(Boolean).join(' · '), short: a.title, image: a.image, who: p.who });
  });
  ev.sort((a, b) => (a.date + a.sort).localeCompare(b.date + b.sort));
  ev.forEach((e) => { e.utc = e.time ? utc(e.date, e.time) : null; });
  m.events = ev;
  const first = t.flights[0], last = t.flights[t.flights.length - 1];
  m.takeoff = utc(first.date, first.dep);
  m.home = utc(last.date, last.arr);
  m.cost = Object.fromEntries(everyone.map((id) => [id, t.days.map((d) => t.plan.filter((p) => p.date === d.date && p.who.includes(id)).reduce((n, p) => n + (m.acts[p.activity].cost || 0), 0))]));
  return m;
}
const eventsFor = (id) => state.model.events.filter((e) => !id || e.who.includes(id));
const nextEvent = (id) => eventsFor(id).find((e) => e.utc && e.utc > now()) || null;
// Today's activities still to come for someone: not ticked off, and not already past their set time.
const leftToday = (id) => eventsFor(id).filter((e) => e.kind === 'activity' && e.date === today() && !isDone(e.id) && (!e.utc || e.utc > now()));
const tonight = () => state.trip.stays.find((s) => s.checkIn <= today() && today() < s.checkOut);
const timeText = (e) => (e.time ? `${e.approx ? '~' : ''}${e.time}` : '');

// Ticks are personal and stay on this phone.
const isDone = (id) => load(STORE.done, []).includes(id);
const toggleDone = (id) => { const d = load(STORE.done, []); save(STORE.done, d.includes(id) ? d.filter((x) => x !== id) : [...d, id]); };

// ---------------------------------------------------------------- layout
const TABS = [['', '🏠', 'Home'], ['plan', '📅', 'Itinerary'], ['map', '🗺️', 'Map'], ['info', '📄', 'Key info']];
function nav(route, over) {
  const days = state.trip.days;
  const cur = (r) => (route === r ? 'aria-current="page"' : '');
  const link = ([r, , l]) => `<a href="#/${r}" ${cur(r)}>${l}</a>`;
  const dayLink = (d) => `<a href="#/${d.id}" ${cur(d.id)}><span aria-hidden="true">${h(d.flag)}</span> ${h(d.word)}<small>${h(fmtDay(d.date))}</small></a>`;
  const onDay = days.some((d) => d.id === route);
  return `<header class="nav ${over ? 'over' : ''}" id="nav"><div class="wrap nav-inner"><a class="logo" href="#/">CPT</a>
    <nav class="nav-links" aria-label="Main">${TABS.slice(0, 2).map(link).join('')}
      <div class="nav-dd"><button type="button" class="nav-dd-btn ${onDay ? 'on' : ''}" data-action="days" aria-expanded="false">The Days <span aria-hidden="true">▾</span></button><div class="nav-dd-menu" hidden>${days.map(dayLink).join('')}</div></div>
      ${TABS.slice(2).map(link).join('')}</nav>
    <div class="nav-tools"><button type="button" class="menu-btn" data-action="menu" aria-label="Open menu">☰</button></div></div></header>
  <div class="menu" id="menu" role="dialog" aria-label="Menu"><div class="menu-head"><span class="logo">CPT</span><button type="button" class="icon-btn" data-action="menu-close" aria-label="Close menu">✕</button></div>
    <nav>${TABS.slice(0, 2).map(link).join('')}<details class="menu-legs" ${onDay ? 'open' : ''}><summary>The Days</summary><div>${days.map(dayLink).join('')}</div></details>${TABS.slice(2).map(link).join('')}<a href="#/print" ${cur('print')}>Print</a></nav>
    <div class="menu-foot"><button type="button" class="btn secondary" data-action="lock">🔒 Lock this device</button></div></div>
  <nav class="tabbar" aria-label="Quick">${TABS.map(([r, i, l]) => `<a href="#/${r}" ${cur(r)}><span aria-hidden="true">${i}</span>${l}</a>`).join('')}</nav>`;
}
function footer() {
  const t = state.trip;
  const line = (c) => `<li>${h(c.name)}<br><a href="${tel(c.phone)}">${h(c.phone)}</a></li>`;
  return `<footer class="footer"><div class="wrap"><div class="footer-grid">
    <div><div class="big">CPT</div><p class="soft">${h(t.trip.dateLabel)}</p></div>
    <div><h4>Emergency</h4><ul>${t.contacts.filter((c) => c.group === 'Emergency').slice(0, 2).map(line).join('')}</ul></div>
    <div><h4>Stays</h4><ul>${t.stays.map(line).join('')}</ul></div>
    <div><h4>More</h4><ul><li><a href="#/info">All contacts →</a></li><li><a href="#/print">Print the plan →</a></li></ul></div></div>
    <div class="footer-bottom"><span>Last updated ${h(fmt(t.meta.updated, { day: 'numeric', month: 'long', year: 'numeric' }))}</span><button type="button" data-action="lock">Lock this device</button></div></div></footer>`;
}

// ---------------------------------------------------------------- components
const dayCount = (d) => { const n = state.trip.plan.filter((p) => p.date === d.date).length; return n ? `${n} ${n === 1 ? 'activity' : 'activities'}` : 'Flight home'; };
const facts = (items, btn) => `<div class="facts">${items.map(([k, v]) => `<div class="fact"><small>${h(k)}</small><strong>${v}</strong></div>`).join('')}${btn}</div>`;

function timeline(events) {
  if (!events.length) return '<div class="empty">Nothing planned.</div>';
  const t = today(), nx = nextEvent(state.person);
  return `<div class="timeline">${state.trip.days.map((d) => {
    const list = events.filter((e) => e.date === d.date);
    if (!list.length) return '';
    return `<section class="tl-day ${d.date === t ? 'today' : ''} ${d.date < t ? 'past' : ''}" data-date="${d.date}">
      <h3 class="tl-date">${fmtDay(d.date)} <a class="leg-tag" href="#/${d.id}">${h(d.flag)} ${h(d.word)} →</a></h3>
      <div class="tl-items">${list.map((e) => `<a class="tl-item ${e === nx ? 'next' : ''} ${e.id && isDone(e.id) ? 'done' : ''}" href="#/${d.id}" style="--tint:${h(d.tint)}">
        ${e.image ? `<span class="tl-pic">${img(e.image, '')}</span>` : `<span class="tl-pic tl-emoji" aria-hidden="true">${e.icon}</span>`}
        <span class="tl-body"><span class="tl-when">${h(timeText(e) || e.tag || '')}</span><span class="tl-title">${h(e.title)}</span><small>${h(e.sub)}</small></span>
        <span class="tl-who">${e.act?.alert ? `${dot('warn')}<span class="sr-only">Check first</span>` : ''}${e.who.length === state.trip.people.length ? '<span class="all">All</span>' : e.who.map(avatar).join('')}</span></a>`).join('')}</div></section>`;
  }).join('')}</div>`;
}

function activityCard(e) {
  const a = e.act, p = state.model.places[a.place], done = isDone(e.id);
  return `<article class="card act ${done ? 'done' : ''}">
    <div class="img">${a.image ? img(a.image, a.title) : `<span class="ph big-emoji" aria-hidden="true">${a.icon}</span>`}<div class="chips">${e.time || e.tag ? `<span class="chip">🕐 ${h(timeText(e) || e.tag)}</span>` : ''}<span class="chip">${h(rand(a))}</span></div>${a.credit ? `<span class="credit">Photo: ${h(a.credit)}</span>` : ''}</div>
    <div class="info"><h3>${h(a.title)}</h3><p class="small muted">${[a.area && h(a.area), e.time && e.tag && h(e.tag)].filter(Boolean).join(' · ')}</p>
      <div class="who">${e.who.map(avatar).join('')}<span class="small muted">${whoLine(e.who)}</span></div>
      ${a.note ? `<p>${h(a.note)}</p>` : ''}${a.alert ? `<p class="note alert">⚠️ ${h(a.alert)}</p>` : ''}
      <div class="actions"><button type="button" class="btn small ${done ? 'ok' : ''}" data-done="${h(e.id)}" aria-pressed="${done}">${done ? '✓ Done' : 'Tick off'}</button>${p ? ext(directions(p), 'Directions') : ''}${a.url ? ext(a.url, /google\.com\/maps|maps\.app/.test(a.url) ? 'Open map' : 'Website') : ''}${a.phone ? `<a class="btn small secondary" href="${tel(a.phone)}">Call</a>` : ''}</div></div></article>`;
}

function flightCard(f) {
  return `<article class="card"><div class="small muted">${fmtDay(f.date)} · ${h(f.airline)} · ${h(f.number)}</div>
    <div class="flight-route"><span>${h(f.from)}</span><span class="line"><span>✈︎</span></span><span>${h(f.to)}</span></div>
    <div class="flight-times"><div><b>${h(f.dep)}</b><small>${h(f.fromName)}</small></div><div><b>${h(f.arr)}</b><small>${h(f.toName)}</small></div></div>
    <p class="note alert">Be at the airport by <b>${h(f.beThere)}</b>. Check-in closes at <b>${h(f.closes)}</b>.</p>
    <dl class="kv"><dt>Reference</dt><dd>${refPill(f.ref)}</dd><dt>Seats</dt><dd>${Object.entries(f.seats).map(([p, s]) => `${h(person(p).name)} ${h(s)}`).join(' · ')}</dd><dt>Bags</dt><dd>${h(f.baggage)}</dd></dl>
    <div class="actions">${docButton(f.document, 'Open booking')}</div></article>`;
}
function stayCard(s) {
  const p = state.model.places[s.place], n = daysBetween(s.checkIn, s.checkOut);
  return `<article class="card stay"><div class="img">${img(s.image, s.name)}<div class="chips"><span class="chip">🌙 ${plural(n, 'night')}</span></div>${s.credit ? `<span class="credit">Photo: ${h(s.credit)}</span>` : ''}</div>
    <div class="info"><h3>${h(s.name)}</h3><p class="muted">${h(s.address)}</p>
      <dl class="kv"><dt>Check in</dt><dd>${fmtDay(s.checkIn)}, from ${h(s.checkInTime)}</dd><dt>Check out</dt><dd>${fmtDay(s.checkOut)}, by ${h(s.checkOutTime)}</dd><dt>Rooms</dt><dd>${h(s.room)}</dd><dt>Reference</dt><dd>${s.ref.split(', ').map(refPill).join(' ')}</dd></dl>
      ${s.notes ? `<p class="note">${h(s.notes)}</p>` : ''}
      <div class="actions"><a class="btn small" href="${tel(s.phone)}">Call</a>${ext(directions(p), 'Directions')}${ext(s.website, 'Website')}${docButton(s.document, 'Booking', 'secondary')}</div></div></article>`;
}
function docButton(id, label, cls = '') {
  const d = state.trip.documents.find((x) => x.id === id);
  return d?.files?.length ? `<button type="button" class="btn small ${cls}" data-open="${h(d.files[0])}">📄 ${h(label)}</button>` : '';
}
const contactCard = (c) => `<div class="contact"><b>${h(c.name)}</b><a href="${tel(c.phone)}">${h(c.phone)}</a>${c.email ? `<a href="mailto:${h(c.email)}">${h(c.email)}</a>` : ''}${c.note ? `<span class="small muted">${h(c.note)}</span>` : ''}</div>`;

// ---------------------------------------------------------------- trip log
function tripLog() {
  const t = state.trip, m = state.model, n = now(), d = today();
  const total = t.days.length, me = state.me?.person;
  let card;
  if (n < m.takeoff) {
    const f = t.flights[0];
    card = `<small class="log-k">Countdown to take-off</small><div class="log-big">${until(m.takeoff, true)}</div><p class="log-sub">${h(f.number)} · ${h(f.from)} → ${h(f.to)} · ${h(fmtDay(f.date))}, ${h(f.dep)}</p>`;
  } else if (n >= m.home) {
    card = `<small class="log-k">Back home</small><div class="log-big">Welcome home</div><p class="log-sub">${h(t.trip.dateLabel)}</p>`;
  } else {
    const i = Math.max(0, t.days.findIndex((x) => x.date === d)), day = t.days[i], stay = tonight(), e = nextEvent(me), left = now() < m.home ? leftToday(me) : [];
    card = `<small class="log-k">Day ${i + 1} of ${total}</small><div class="log-big">${h(day.word)}</div>
      <p class="log-sub">${stay ? `🌙 Tonight: ${h(stay.name)}` : '✈️ Heading home'}</p>
      ${left.length ? `<p class="log-next"><span>Still today${me ? ' for you' : ''}</span> ${left.map((x) => h(x.short)).join(' · ')}</p>` : ''}
      ${e ? `<p class="log-next"><span>Next set time</span> ${h(e.short)} · ${e.date === d ? '' : `${h(fmtDay(e.date))}, `}${h(timeText(e))} · in ${until(e.utc)}</p>` : ''}`;
  }
  return `<section class="section triplog" id="triplog"><div class="wrap"><div class="log-card">${card}</div>
    <ol class="log-strip" aria-label="Every day of the trip">${t.days.map((x) => {
    const st = x.date < d || n >= m.home ? 'past' : x.date === d ? 'now' : 'future';
    return `<li class="log-item ${st}" style="--tint:${h(x.tint)}"><a href="#/${x.id}"><small>${h(fmtDay(x.date))}</small><b>${h(x.word)}</b><span class="log-flag">${st === 'past' ? '✓' : h(x.flag)}</span></a></li>`;
  }).join('')}</ol></div></section>`;
}
function tick() {
  let crossed = tick.day !== today();
  document.querySelectorAll('[data-until]').forEach((el) => {
    const ms = Number(el.dataset.until) - now();
    if (ms <= 0) crossed = true;
    el.textContent = countdown(ms, el.dataset.sec === '1');
  });
  const log = document.getElementById('triplog');
  if (log && crossed) { log.outerHTML = tripLog(); centreLog(); }
  tick.day = today();
}
function centreLog() {
  const s = document.querySelector('.log-strip'), c = s?.querySelector('.now');
  if (c) s.scrollLeft = c.offsetLeft - s.offsetLeft - (s.clientWidth - c.offsetWidth) / 2;
}

// ---------------------------------------------------------------- live location
// Each person who taps "Share my location" sends their own position while the app is open.
// Their token comes from Google sign-in, so nobody can post as someone else.
const loc = { people: load(STORE.loc, {}), watch: null };
const canLocate = () => Boolean(state.auth.keyEndpoint && state.me);
const km = (a, b) => {
  const r = Math.PI / 180;
  return 12742 * Math.asin(Math.sqrt(Math.sin((b.lat - a.lat) * r / 2) ** 2 + Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin((b.lng - a.lng) * r / 2) ** 2));
};
function nearName(p) {
  const [place, d] = state.trip.places.map((x) => [x, km(p, x)]).sort((a, b) => a[1] - b[1])[0];
  if (d < 0.25) return `At ${place.name}`;
  if (d < 2) return `Near ${place.name}`;
  if (d < 60) return `${Math.round(d)} km from ${place.name}`;
  return `${p.lat.toFixed(2)}, ${p.lng.toFixed(2)}`;
}
async function api(body) {
  // text/plain keeps this a "simple" request, which Apps Script accepts without a CORS preflight.
  const res = await fetch(state.auth.keyEndpoint, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify(body) });
  return res.json();
}
const locApi = (action, extra) => api({ action, ...state.me, ...extra });

async function fetchLoc() {
  if (!canLocate() || !navigator.onLine) return;
  try {
    const out = await locApi('loc-get');
    if (out.ok) { loc.people = out.people; save(STORE.loc, loc.people); } else if (out.error === 'not-allowed') { loc.denied = true; }
  } catch { /* offline: keep the last known positions */ }
  updateLive();
}
function onPosition(p) {
  if (!prefs.share) return;
  const pt = { lat: +p.coords.latitude.toFixed(5), lng: +p.coords.longitude.toFixed(5), acc: Math.round(p.coords.accuracy), ts: Date.now() };
  const prev = loc.sent;
  if (prev && km(prev, pt) < 0.05 && pt.ts - prev.ts < 2 * MIN) return;
  loc.sent = pt;
  save(STORE.queue, [...load(STORE.queue, []), pt].slice(-100));
  loc.people = { ...loc.people, [state.me.person]: { trail: loc.people[state.me.person]?.trail || [], last: pt } };
  updateLive(); flushLoc();
}
async function flushLoc() {
  const q = load(STORE.queue, []);
  if (flushLoc.busy || !q.length || !prefs.share || !canLocate() || !navigator.onLine) return;
  flushLoc.busy = true;
  try {
    const out = await locApi('loc-put', { points: q });
    const sent = new Set(q.map((x) => x.ts));
    if (out.ok) save(STORE.queue, load(STORE.queue, []).filter((x) => !sent.has(x.ts)));
    // Stopped sharing while this was in flight: take the point back off the server.
    if (!prefs.share) await locApi('loc-clear');
  } catch { /* no signal: sent next time */ } finally { flushLoc.busy = false; }
}
function startWatch() {
  if (loc.watch !== null || !prefs.share || !canLocate() || !navigator.geolocation) return;
  loc.watch = navigator.geolocation.watchPosition(onPosition, (err) => {
    if (err.code === 1) { stopSharing(); toast('Location is blocked for this site. Allow it in your phone\'s settings.'); }
  }, { enableHighAccuracy: true, maximumAge: 30e3, timeout: MIN });
}
function stopSharing() {
  if (loc.watch !== null) navigator.geolocation.clearWatch(loc.watch);
  loc.watch = null; loc.sent = null; prefs.share = false; save(STORE.prefs, prefs); save(STORE.queue, []);
  if (state.me) { delete loc.people[state.me.person]; save(STORE.loc, loc.people); }
  if (canLocate()) locApi('loc-clear').catch(() => toast('You\'re offline, so your last position may still show. Tap Stop again later.'));
  updateLive();
}
function toggleShare() {
  if (prefs.share) { stopSharing(); toast('Stopped. Your position has been removed.'); return; }
  if (!navigator.geolocation) { toast('This browser can\'t share its location'); return; }
  prefs.share = true; save(STORE.prefs, prefs); startWatch(); updateLive(); toast('Sharing while the app is open');
}
function peoplePanel() {
  return `<div class="people" data-people></div><div class="live-bar" data-livebar></div>`;
}
function updateLive() {
  if (!state.trip) return;
  document.querySelectorAll('[data-people]').forEach((el) => {
    el.innerHTML = state.trip.people.map((p) => {
      const last = loc.people[p.id]?.last, stale = !last || Date.now() - last.ts > 30 * MIN;
      return `<button type="button" class="person ${stale ? 'stale' : ''}" data-person="${h(p.id)}" ${last ? '' : 'disabled'} style="--c:${h(p.color)}">${avatar(p.id)}<span><b>${h(p.name)}${state.me?.person === p.id ? ' (you)' : ''}</b><small>${last ? `${h(nearName(last))}<br>${h(ago(last.ts))}` : 'Not sharing'}</small></span></button>`;
    }).join('');
  });
  document.querySelectorAll('[data-livebar]').forEach((el) => {
    if (!state.auth.keyEndpoint) el.innerHTML = '<span class="live-text muted">Live location switches on once Google sign-in is set up.</span>';
    else if (!state.me || loc.denied) el.innerHTML = '<span class="live-text">Sign in with Google to see everyone and share your location.</span><button type="button" class="btn small" data-action="signin">Sign in</button>';
    else el.innerHTML = `<span class="live-dot ${prefs.share ? 'on' : ''}"></span><span class="live-text">${prefs.share ? 'You\'re sharing. Your position updates while this app is open on your screen.' : 'You\'re not sharing. The others can\'t see you.'}</span><button type="button" class="btn small ${prefs.share ? 'secondary' : ''}" data-action="share">${prefs.share ? 'Stop' : 'Share my location'}</button>`;
  });
  state.maps.forEach(drawPeople);
}
function drawPeople(map) {
  const L = window.L;
  map._people?.remove();
  const g = L.layerGroup();
  state.trip.people.forEach((p) => {
    const d = loc.people[p.id];
    if (!d?.last) return;
    const at = [d.last.lat, d.last.lng], stale = Date.now() - d.last.ts > 30 * MIN;
    if (d.trail?.length) L.polyline([...d.trail, at], { color: p.color, weight: 3, opacity: 0.45 }).addTo(g);
    L.marker(at, { icon: L.divIcon({ className: '', html: `<div class="you ${stale ? 'stale' : ''}" style="--c:${h(p.color)}">${h(p.name.slice(0, 3))}</div>`, iconSize: [38, 38], iconAnchor: [19, 19] }), zIndexOffset: 1000, title: p.name })
      .bindPopup(`<div class="popup"><h4>${h(p.name)}</h4><span class="small">${h(nearName(d.last))} · ${h(ago(d.last.ts))}<br>Accurate to about ${h(d.last.acc)} m</span>${ext(directions(d.last), `Directions to ${p.name}`, 'btn small')}</div>`).addTo(g);
  });
  map._people = g.addTo(map);
}

// ---------------------------------------------------------------- map
const mapBlock = (id, day = '') => `<div class="map-shell ${day ? 'compact' : ''}"><div class="map" id="${id}" data-map data-day="${day}" role="region" aria-label="Map"></div>${day ? '' : '<div class="map-tools"><button type="button" class="btn small secondary" data-action="fit-people">📍 Find everyone</button></div>'}</div>`;
function dayPlaces(day) {
  const t = state.trip, ids = new Map();
  const add = (id, d) => { if (id && !ids.has(id)) ids.set(id, d); };
  t.days.filter((d) => !day || d.id === day).forEach((d) => {
    t.plan.filter((p) => p.date === d.date).forEach((p) => add(state.model.acts[p.activity].place, d));
    t.stays.filter((s) => s.checkIn <= d.date && d.date <= s.checkOut).forEach((s) => add(s.place, d));
    if (t.flights.some((f) => f.date === d.date)) add('cpt', d);
  });
  return [...ids].map(([id, d]) => ({ ...state.model.places[id], day: d }));
}
function mountMaps() {
  document.querySelectorAll('[data-map]').forEach((el) => {
    const L = window.L;
    if (!L) { el.innerHTML = '<p class="empty">The map needs a connection the first time.</p>'; return; }
    const map = L.map(el, { scrollWheelZoom: false, zoomSnap: 0.25 });
    state.maps.push(map);
    L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', { attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors', maxZoom: 19, className: 'tiles-soft' }).addTo(map);
    const pts = dayPlaces(el.dataset.day);
    pts.forEach((p) => {
      const stay = state.trip.stays.find((s) => s.place === p.id);
      const acts = state.trip.activities.filter((a) => a.place === p.id);
      const pic = stay?.image || acts[0]?.image;
      L.marker([p.lat, p.lng], { title: p.name, icon: L.divIcon({ className: '', html: `<div class="pin ${stay ? 'stay-pin' : ''}" style="--tint:${stay ? '#111' : h(p.day.tint)}"></div>`, iconSize: [22, 22], iconAnchor: [11, 11], popupAnchor: [0, -10] }) })
        .bindPopup(`<div class="popup">${pic ? `<div class="pic">${img(pic, p.name)}</div>` : ''}<span class="small muted">${stay ? 'Where we\'re staying' : h(`${fmtDay(p.day.date)} · ${p.day.word}`)}</span><h4>${h(p.name)}</h4>${ext(directions(p), 'Directions', 'btn small')}<a class="small" href="#/${p.day.id}">Open the day →</a></div>`, { minWidth: 220, maxWidth: 240 }).addTo(map);
    });
    // The overview opens on the city, where most pins are; Cape Point and the winelands are a pinch away.
    if (pts.length) map.fitBounds(L.latLngBounds(pts.map((p) => [p.lat, p.lng])).pad(0.12), { maxZoom: 14 });
    map.on('popupopen', (e) => hydrate(e.popup.getElement()));
    drawPeople(map);
  });
}
function focusMap(points) {
  const map = state.maps[0];
  if (!map || !points.length) { toast('Nobody is sharing right now'); return; }
  map.getContainer().scrollIntoView({ behavior: 'smooth', block: 'center' });
  if (points.length === 1) map.flyTo(points[0], 15, { duration: 0.8 });
  else map.flyToBounds(window.L.latLngBounds(points).pad(0.3), { maxZoom: 15, duration: 0.8 });
}

// ---------------------------------------------------------------- pages
function pageHome() {
  const t = state.trip, d = today();
  const day = t.days.find((x) => x.date >= d) || t.days[0];
  const n = daysBetween(d, t.trip.start);
  const slides = [t.trip.image, ...t.days.slice(0, 5).map((x) => x.image)];
  return nav('', true) + `<section class="hero"><div class="hero-bg">${slides.map((s, i) => `<div class="fade ${i ? '' : 'on'}">${img(s, '')}</div>`).join('')}</div>
    <div class="wrap hero-content"><h1 class="hero-word">${h(t.trip.title)}</h1><p class="hero-sub">${t.people.map((p) => h(p.name)).join(' · ')} · ${h(t.trip.dateLabel)}</p>
    ${facts([['Days', t.days.length], ['Nights', daysBetween(t.trip.start, t.trip.end)], ['Stays', t.stays.length], ['Up next', n > 1 ? `${n} days to go` : n === 1 ? 'Tomorrow!' : now() >= state.model.home ? 'Welcome home' : h((leftToday(state.me?.person)[0] || nextEvent(state.me?.person))?.short || 'Enjoy today')]], '<a class="btn white facts-btn" href="#/plan">Open itinerary</a>')}</div></section>
  ${tripLog()}
  <section class="section"><div class="wrap">${chipNo('01', 'Where is everyone?')}<div class="sec-head"><h2 class="headline">Find the family</h2><p>Tap a name to jump to them on the map.</p></div>${peoplePanel()}${mapBlock('map-home')}</div></section>
  <section class="section"><div class="wrap">${chipNo('02', 'The Days')}<div class="sec-head"><h2 class="headline">Pick a day</h2><p>Photos, times, costs and directions for each one.</p></div>
    <div class="leg-cards">${t.days.map((x) => `<a class="leg-card ${x === day ? 'current' : ''}" href="#/${x.id}" style="--tint:${h(x.tint)}"><div class="img">${img(x.image, x.word)}<div class="chips"><span class="chip">${h(fmtDay(x.date))}</span></div></div><div class="body"><h3>${h(x.flag)} ${h(x.word)}</h3><p>${h(x.intro)}</p><div class="foot"><span class="small muted">${dayCount(x)}</span><span class="arrow" aria-hidden="true">↗</span></div></div></a>`).join('')}</div></div></section>
  <section class="section"><div class="wrap family">${chipNo('03', 'The Family')}<h2 class="headline">${h(t.trip.subtitle)}</h2><figure>${img(t.trip.familyPhoto, 'The family together at a restaurant table')}</figure><p>${h(t.trip.story)}</p></div></section>
  <section class="section"><div class="wrap teasers"><a class="teaser" href="#/info"><span class="big">📄</span>${chipNo('04', 'Key info')}<h3>Bookings &amp; links</h3><p class="muted">Flights, stays, tickets and costs</p></a><a class="teaser dark" href="#/info?contacts"><span class="big">📞</span>${chipNo('05', 'Contacts')}<h3>Who to call</h3><p class="muted">Emergency numbers, hotels and venues</p></a></div></section>` + footer();
}
function pagePlan() {
  const btn = (id, label) => `<button type="button" data-filter="${h(id)}" aria-pressed="${state.person === id}">${h(label)}</button>`;
  return nav('plan') + `<main class="wrap"><div class="page-head"><h1 class="hero-word">Itinerary</h1><p>Times show only where one is set. An amber dot means something to check first.</p></div>
    <div class="chipbar">${btn('', 'Everyone')}${state.trip.people.map((p) => btn(p.id, p.name)).join('')}</div>${timeline(eventsFor(state.person))}</main>` + footer();
}
function pageMap() {
  return nav('map') + `<main class="wrap"><div class="page-head tight"><h1 class="hero-word">Map</h1><p>Round badges are people, small pins are places and black pins are where we're staying.</p></div>${peoplePanel()}${mapBlock('map-full')}
    <p class="small muted legend">${state.trip.days.map((d) => `<span><i style="background:${h(d.tint)}"></i>${h(fmt(d.date, { weekday: 'short' }))} ${h(d.word)}</span>`).join('')}</p></main>` + footer();
}
function pageDay(d) {
  const t = state.trip, i = t.days.indexOf(d), prev = t.days[i - 1], next = t.days[i + 1];
  const acts = eventsFor().filter((e) => e.date === d.date && e.kind === 'activity');
  const flights = t.flights.filter((f) => f.date === d.date);
  const stays = t.stays.filter((s) => s.checkIn === d.date || (s.checkOut === d.date && !t.stays.some((x) => x.checkIn === d.date)));
  const sleep = t.stays.find((s) => s.checkIn <= d.date && d.date < s.checkOut);
  const sec = (title, body) => `<section class="leg-sec"><div class="tint-line"></div><h2 class="h2">${title}</h2>${body}</section>`;
  const flightSec = flights.length ? sec('Flight', `<div class="cards">${flights.map(flightCard).join('')}</div>`) : '';
  return nav(d.id, true) + `<div style="--tint:${h(d.tint)}"><section class="hero leg"><div class="hero-bg">${img(d.image, '')}</div>${d.credit ? `<span class="hero-credit">Photo: ${h(d.credit)}</span>` : ''}
    <div class="wrap hero-content"><p class="hero-sub">${h(d.flag)} Day ${i + 1} of ${t.days.length} · ${h(fmt(d.date, { weekday: 'long', day: 'numeric', month: 'long' }))}</p><h1 class="hero-word">${h(d.word)}</h1>
    ${facts([['Activities', acts.length], ['Flights', flights.length], ['Tonight', sleep ? h(state.model.places[sleep.place].name) : 'Home'], ['To check', acts.filter((e) => e.act.alert).length || 'Nothing']], `<a class="btn white facts-btn" href="#/plan">Full itinerary</a>`)}</div></section>
    <main class="wrap"><section class="leg-sec glance"><p>${h(d.intro)}</p></section>
    ${i === 0 ? flightSec : ''}${acts.length ? sec('The plan', `<div class="cards acts">${acts.map(activityCard).join('')}</div>`) : ''}${i ? flightSec : ''}
    ${stays.length ? sec('Where we\'re staying', `<div class="stays">${stays.map(stayCard).join('')}</div>`) : ''}${sec('Map', mapBlock('map-day', d.id))}
    <div class="leg-nav">${prev ? `<a class="btn secondary" href="#/${prev.id}">← ${h(prev.word)}</a>` : ''}<span></span>${next ? `<a class="btn secondary" href="#/${next.id}">${h(next.word)} →</a>` : ''}</div></main></div>` + footer();
}
function costTable() {
  const t = state.trip, c = state.model.cost, spend = t.days.map((d, i) => [d, i]).filter(([, i]) => t.people.some((p) => c[p.id][i]));
  return `<div class="table-wrap"><table class="costs"><thead><tr><th></th>${spend.map(([d]) => `<th>${h(fmt(d.date, { weekday: 'short' }))}</th>`).join('')}<th>Total</th></tr></thead><tbody>${t.people.map((p) => `<tr><td>${h(p.name)}</td>${spend.map(([, i]) => `<td>R${c[p.id][i]}</td>`).join('')}<td><b>R${c[p.id].reduce((a, b) => a + b, 0).toLocaleString('en-GB')}</b></td></tr>`).join('')}</tbody></table></div><p class="small muted under">Planned spend on activities and meals. Flights, stays, car hire, fuel and parking are not included.</p>`;
}
const contactGroups = () => [...new Set(state.trip.contacts.map((c) => c.group))].map((g) => [g, state.trip.contacts.filter((c) => c.group === g)]);
function pageInfo() {
  const t = state.trip, sec = (id, title, body) => `<section class="leg-sec" id="${id}"><h2 class="h2">${title}</h2>${body}</section>`;
  return nav('info') + `<main class="wrap"><div class="page-head"><h1 class="hero-word">Key info</h1><p>Bookings, links, costs and who to call.</p><div class="actions"><button type="button" class="btn" data-action="save-offline">⬇︎ Save everything offline</button><a class="btn secondary" href="#/print">🖨 Print</a></div></div>
    ${sec('flights', 'Flights', `<div class="cards">${t.flights.map(flightCard).join('')}</div>`)}
    ${sec('stays', 'Stays', `<div class="stays">${t.stays.map(stayCard).join('')}</div>`)}
    ${sec('contacts', 'Contacts', contactGroups().map(([g, list]) => `<h3 class="group">${h(g)}</h3><div class="contact-grid">${list.map(contactCard).join('')}</div>`).join(''))}
    ${sec('links', 'Useful links', `<div class="linklist">${t.links.map((l) => ext(l.url, `${l.title} ↗`, 'link-row')).join('')}</div>`)}
    ${sec('costs', 'Costs per person', costTable())}
    ${sec('docs', 'Documents', `<div class="doc-grid">${t.documents.map((d) => `<article class="doc"><div class="doc-head"><span class="doc-icon">PDF</span><div><b>${h(d.title)}</b><span class="small muted">${h(d.sub)}</span></div></div><div class="actions">${docButton(d.id, 'Open') || '<span class="tbc">Not in the app yet</span>'}</div></article>`).join('')}</div>`)}</main>` + footer();
}
function pagePrint() {
  const t = state.trip;
  const table = (cols, rows) => `<table><thead><tr>${cols.map((c) => `<th>${c}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  return nav('print') + `<main class="wrap"><div class="print-tools"><button type="button" class="btn" data-action="print">🖨 Print or save as PDF</button></div><article class="print-page">
    <header class="print-head"><div><h1>${h(t.trip.title)}</h1><p>${t.people.map((p) => h(p.name)).join(', ')} · ${h(t.trip.dateLabel)}</p></div></header>
    <section><h2>Flights</h2>${table(['Date', 'Flight', 'Departs', 'Lands', 'Be there', 'Reference'], t.flights.map((f) => [fmtDay(f.date), `${h(f.number)} ${h(f.from)} → ${h(f.to)}`, h(f.dep), h(f.arr), h(f.beThere), h(f.ref)]))}</section>
    <section><h2>Stays</h2>${table(['Dates', 'Where', 'Phone', 'Reference'], t.stays.map((s) => [`${fmtShort(s.checkIn)} to ${fmtShort(s.checkOut)}`, `${h(s.name)}<br><span class="muted">${h(s.address)}</span>`, h(s.phone), h(s.ref)]))}</section>
    <section><h2>Plan</h2>${table(['Day', 'Time', 'Activity', 'Who', 'Cost each'], eventsFor().filter((e) => e.kind === 'activity').map((e) => [fmtDay(e.date), h(timeText(e) || e.tag || ''), h(e.title), whoLine(e.who), h(rand(e.act))]))}</section>
    <section><h2>Contacts</h2>${table(['Name', 'Phone'], t.contacts.map((c) => [h(c.name), h(c.phone)]))}</section></article></main>`;
}

// ---------------------------------------------------------------- lock screen and sign-in
const googleOn = () => Boolean(state.auth.googleClientId && state.auth.keyEndpoint);
function lockScreen(msg = '') {
  const g = googleOn();
  clearMaps();
  app.innerHTML = `<main class="lock"><div class="lock-card"><h1>CPT</h1><p>${g ? 'Private family trip. Sign in with Google, or type the three-word password.' : 'Private family trip. Type the three-word password to open it.'}</p>
    ${g ? '<div class="gsi" id="gsi"></div>' : ''}<p class="lock-error" role="alert">${h(msg)}</p>
    <details open><summary>${g ? 'Or use the password' : 'Password'}</summary><form class="lock-form" id="unlock"><label class="sr-only" for="pass">Password</label><input id="pass" type="text" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" placeholder="three words" required><button class="btn white" type="submit">Open</button></form></details>
  </div></main><div class="toast" id="toast" role="status"></div>`;
  document.getElementById('unlock').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector('button'); btn.disabled = true; btn.textContent = 'Opening…';
    try { await unlock(await keyFromPassword(document.getElementById('pass').value, state.bundle)); } catch { lockScreen('That password didn\'t work. Check the spelling of each word.'); }
  });
  if (g) setupGoogle();
}
const lockMsg = (m) => { const el = document.querySelector('.lock-error'); if (el) el.textContent = m; };
let gsi = null;
function loadGsi() {
  gsi ||= new Promise((yes, no) => {
    const s = document.createElement('script');
    s.src = 'https://accounts.google.com/gsi/client'; s.onload = yes;
    s.onerror = () => { gsi = null; s.remove(); no(new Error('gsi')); };
    document.head.append(s);
  });
  return gsi;
}
async function setupGoogle() {
  const el = document.getElementById('gsi');
  try { await loadGsi(); } catch { lockMsg('Google sign-in needs a connection.'); return; }
  if (!el.isConnected) return;
  google.accounts.id.initialize({ client_id: state.auth.googleClientId, callback: onGoogle, auto_select: false });
  google.accounts.id.renderButton(el, { theme: 'filled_black', shape: 'pill', size: 'large', text: 'signin_with', width: 280 });
}
async function onGoogle({ credential }) {
  lockMsg('Checking your account…');
  let out;
  try { out = await api({ action: 'key', credential }); } catch { lockMsg('Couldn\'t reach the sign-in service. Check your connection and try again.'); return; }
  if (!out.ok) {
    lockMsg({ 'not-allowed': `${out.email} isn't on the list. Try your other Google account, or ask for it to be added.`, 'not-configured': 'Google sign-in isn\'t finished being set up yet.', expired: 'That took too long. Please try again.' }[out.error] || 'Google sign-in didn\'t work. Please try again.');
    return;
  }
  try {
    state.me = { person: out.person, token: out.token }; loc.denied = false;
    await unlock(b64(out.key));
    save(STORE.me, state.me);
  } catch { state.me = null; lockMsg('You\'re signed in, but the site key is out of date (SITE_KEY in Apps Script).'); }
}
async function unlock(raw) {
  const key = await importKey(raw);
  const data = await openBundle(state.bundle, key);
  save(STORE.key, toB64(raw));
  start(key, data);
}
function lock() {
  if (prefs.share) stopSharing();
  Object.values(STORE).filter((k) => k !== STORE.done).forEach((k) => localStorage.removeItem(k));
  window.google?.accounts?.id?.disableAutoSelect();
  state.urls.forEach((p) => p.then(URL.revokeObjectURL, () => {})); state.urls.clear();
  Object.assign(state, { me: null, key: null, trip: null, model: null, manifest: {}, person: '' });
  loc.people = {};
  history.replaceState(null, '', location.pathname + location.search);
  document.title = 'Cape Town';
  lockScreen();
}

// ---------------------------------------------------------------- router and events
const ROUTES = { '': pageHome, plan: pagePlan, map: pageMap, info: pageInfo, print: pagePrint };
function clearMaps() { state.maps.forEach((m) => m.remove()); state.maps = []; }
function render(keepScroll = false) {
  const [route, sub] = location.hash.replace(/^#\/?/, '').split('?');
  const day = state.trip.days.find((d) => d.id === route), y = window.scrollY;
  clearMaps(); clearInterval(render.fade);
  app.innerHTML = (day ? pageDay(day) : (ROUTES[route] || pageHome)()) + `<span class="badge offline ${navigator.onLine ? '' : 'show'}" id="offline">${dot('warn')} Offline</span><div class="toast" id="toast" role="status"></div>`;
  document.title = `Cape Town${day ? ` · ${day.word}` : ''}`;
  hydrate(); mountMaps(); updateLive(); centreLog(); tick.day = today(); solidNav();
  const fades = document.querySelectorAll('.hero-bg .fade');
  if (fades.length > 1 && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
    let i = 0;
    render.fade = setInterval(() => { fades[i].classList.remove('on'); i = (i + 1) % fades.length; fades[i].classList.add('on'); }, 6000);
  }
  if (keepScroll) { window.scrollTo({ top: y, behavior: 'instant' }); return; }
  const target = sub ? document.getElementById(sub) : route === 'plan' && document.querySelector('.tl-day.today');
  window.scrollTo({ top: target ? target.getBoundingClientRect().top + window.scrollY - 80 : 0, behavior: 'instant' });
}
const solidNav = () => { const n = document.querySelector('.nav.over'); if (n) n.classList.toggle('solid', window.scrollY > window.innerHeight * 0.5); };
window.addEventListener('scroll', solidNav, { passive: true });

function toast(msg) {
  const t = document.getElementById('toast'); if (!t) return;
  t.textContent = msg; t.classList.add('show');
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 3000);
}
async function openFile(path) {
  // The tab is opened straight away: iPhones block windows that open after a wait.
  const w = window.open('', '_blank');
  try { const u = await fileURL(path); if (w) w.location = u; else location.href = u; } catch { w?.close(); toast('Couldn\'t load that file. Are you offline?'); }
}
async function saveOffline(btn) {
  const paths = Object.keys(state.manifest); let ok = 0; btn.disabled = true;
  for (const p of paths) { try { await fileURL(p); ok++; } catch { /* counted below */ } btn.textContent = `Saving ${ok}/${paths.length}…`; }
  btn.disabled = false; btn.textContent = ok === paths.length ? '✓ Saved on this phone' : `Saved ${ok} of ${paths.length}. Tap to retry`;
}
const ACTIONS = {
  menu: () => document.getElementById('menu').classList.add('open'),
  'menu-close': () => document.getElementById('menu').classList.remove('open'),
  days: (b) => { const m = b.nextElementSibling; m.hidden = !m.hidden; b.setAttribute('aria-expanded', String(!m.hidden)); },
  share: toggleShare, signin: () => lockScreen(), lock, print: () => window.print(), 'save-offline': saveOffline,
  'fit-people': () => focusMap(Object.values(loc.people).filter((d) => d.last).map((d) => [d.last.lat, d.last.lng])),
};
document.addEventListener('click', async (e) => {
  const at = (sel) => e.target.closest(sel);
  if (!at('.nav-dd')) document.querySelectorAll('.nav-dd-menu').forEach((m) => { m.hidden = true; });
  if (at('.menu nav a')) document.getElementById('menu')?.classList.remove('open');
  let b;
  if ((b = at('[data-action]'))) ACTIONS[b.dataset.action](b);
  else if ((b = at('[data-copy]'))) { try { await navigator.clipboard.writeText(b.dataset.copy); toast(`Copied ${b.dataset.copy}`); } catch { toast(b.dataset.copy); } }
  else if ((b = at('[data-open]'))) openFile(b.dataset.open);
  else if ((b = at('[data-done]'))) { toggleDone(b.dataset.done); const on = isDone(b.dataset.done); b.textContent = on ? '✓ Done' : 'Tick off'; b.classList.toggle('ok', on); b.setAttribute('aria-pressed', on); b.closest('.act').classList.toggle('done', on); }
  else if ((b = at('[data-filter]'))) { state.person = b.dataset.filter; render(true); }
  else if ((b = at('[data-person]'))) { const l = loc.people[b.dataset.person]?.last; if (l) focusMap([[l.lat, l.lng]]); }
});
window.addEventListener('hashchange', () => state.trip && render());
window.addEventListener('online', () => { document.getElementById('offline')?.classList.remove('show'); refresh(); flushLoc(); fetchLoc(); });
window.addEventListener('offline', () => document.getElementById('offline')?.classList.add('show'));
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && state.trip) { refresh(); tick(); startWatch(); flushLoc(); fetchLoc(); } });

// ---------------------------------------------------------------- boot
function start(key, data) {
  state.key = key; state.trip = data.trip; state.manifest = data.manifest; state.model = buildModel(data.trip);
  if (state.me && !state.model.people[state.me.person]) state.me = null;
  render();
  if (!start.on) {
    start.on = true;
    setInterval(() => state.trip && tick(), 1000);
    setInterval(() => { if (state.trip && document.visibilityState === 'visible') { flushLoc(); fetchLoc(); } }, 30e3);
  }
  startWatch(); flushLoc(); fetchLoc();
}
async function fetchBundle() {
  const res = await fetch('data/bundle.json', { cache: 'no-cache' });
  if (!res.ok) throw new Error(`bundle ${res.status}`);
  return res.json();
}
async function refresh() {
  try {
    const b = await fetchBundle();
    if (!state.key || b.ct === state.bundle.ct) return;
    const data = await openBundle(b, state.key);
    state.bundle = b; state.trip = data.trip; state.manifest = data.manifest; state.model = buildModel(data.trip);
    render(true); toast('Updated with the latest plan');
  } catch { /* offline, or the key changed: keep what we have */ }
}
async function boot() {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  const auth = fetch('auth.json', { cache: 'no-cache' }).then((r) => r.json()).catch(() => ({}));
  try { state.bundle = await fetchBundle(); } catch { app.innerHTML = '<main class="wrap page-head"><h1 class="hero-word">Offline</h1><p>Open this once with a connection and it will work offline after that.</p></main>'; return; }
  Object.assign(state.auth, await auth);
  const saved = load(STORE.key, null);
  if (!saved) { lockScreen(); return; }
  let key, data;
  try { key = await importKey(b64(saved)); data = await openBundle(state.bundle, key); } catch { localStorage.removeItem(STORE.key); lockScreen('The password has changed. Please open the app with the new one.'); return; }
  start(key, data);
}
boot();
