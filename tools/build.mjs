#!/usr/bin/env node
// Checks content/trip.json, encrypts it with its photos and documents, and writes docs/data/.
//   node tools/build.mjs            normal build
//   node tools/build.mjs --rotate   new site key: signs everyone out, and SITE_KEY in Apps Script must be updated.
// To change only the password, edit content/PASSPHRASE.txt and run a normal build
import { readFile, writeFile, readdir, mkdir, unlink } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createHmac, randomBytes } from 'node:crypto';
import { join, extname } from 'node:path';
import { CONTENT, DATA, BUNDLE, KEY_FILE, passphrase, deriveKey, encrypt, readBundle, openBundle } from './lib.mjs';

const ITER = 1000000; // high, because the password is three short words
const ROTATE = process.argv.includes('--rotate');
const MIME = { '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp', '.pdf': 'application/pdf' };
const FILES = join(DATA, 'f');
const fail = (list) => { console.error('\n✖ Fix these, then build again:\n' + list.map((x) => '   • ' + x).join('\n') + '\n'); process.exit(1); };

let trip;
try { trip = JSON.parse(await readFile(join(CONTENT, 'trip.json'), 'utf8')); } catch (e) { fail([`content/trip.json: ${e.message}`]); }

// ---------- 1. validate ----------
const bad = [];
const check = (ok, msg) => { if (!ok) bad.push(msg); };
const isDate = (d) => /^\d{4}-\d\d-\d\d$/.test(d);
const isTime = (t) => t == null || /^\d\d:\d\d$/.test(t);
const ids = (list) => new Set(list.map((x) => x.id));
const people = ids(trip.people), places = ids(trip.places), acts = ids(trip.activities);
const dates = new Set(trip.days.map((d) => d.date));
trip.days.forEach((d) => check(isDate(d.date), `days (${d.id}): bad date`));
trip.activities.forEach((a) => {
  check(!a.place || places.has(a.place), `activities (${a.id}): unknown place "${a.place}"`);
  check(a.cost === null || typeof a.cost === 'number', `activities (${a.id}): cost must be a number or null`);
});
trip.plan.forEach((p, i) => {
  const w = `plan[${i}] (${p.activity})`;
  check(acts.has(p.activity), `${w}: unknown activity`);
  check(dates.has(p.date), `${w}: ${p.date} is not a day of the trip`);
  check(isTime(p.time) && /^\d\d:\d\d$/.test(p.sort), `${w}: time and sort must look like 09:30`);
  check(p.who.length && p.who.every((x) => people.has(x)), `${w}: unknown person in "who"`);
});
trip.flights.forEach((f) => check(isDate(f.date) && isTime(f.dep) && isTime(f.arr) && isTime(f.beThere), `flights (${f.number}): bad date or time`));
trip.stays.forEach((s) => check(places.has(s.place) && isDate(s.checkIn) && s.checkIn < s.checkOut, `stays (${s.name}): bad place or dates`));

// ---------- 2. collect files ----------
const files = new Set();
const ref = (f, where) => { if (!f) return; if (existsSync(join(CONTENT, f))) files.add(f); else bad.push(`${where}: content/${f} not found`); };
[...trip.days, ...trip.activities, ...trip.stays].forEach((x) => ref(x.image, x.id));
ref(trip.trip.image, 'trip.image');
ref(trip.trip.familyPhoto, 'trip.familyPhoto');
const docFiles = existsSync(join(CONTENT, 'documents')) ? (await readdir(join(CONTENT, 'documents'))).filter((f) => MIME[extname(f).toLowerCase()]).sort() : [];
trip.documents.forEach((d) => {
  d.files = docFiles.filter((f) => f.startsWith(d.id)).map((f) => `documents/${f}`);
  d.files.forEach((f) => files.add(f));
});
if (bad.length) fail(bad);
docFiles.filter((f) => !files.has(`documents/${f}`)).forEach((f) => console.warn(`  ⚠️  content/documents/${f} matches no document id, so it isn't on the site.`));
const missing = trip.documents.filter((d) => !d.files.length);
console.log(`  ✓ ${trip.days.length} days, ${trip.activities.length} activities, ${trip.flights.length} flights, ${trip.stays.length} stays`);
console.log(`  📄 Documents in the app: ${trip.documents.length - missing.length} of ${trip.documents.length}`);
missing.forEach((d) => console.log(`       missing: content/documents/${d.id}.pdf`));

// ---------- 3. key ----------
const pass = passphrase();
const existing = readBundle();
let key = existsSync(KEY_FILE) ? Buffer.from((await readFile(KEY_FILE, 'utf8')).trim(), 'base64') : null;
if (!key && existing && !ROTATE) {
  try { key = openBundle(existing, pass).key; } catch { fail(['content/SITE_KEY.txt is missing and the password doesn\'t open the last build. Restore the file, or use --rotate for a new key.']); }
}
const newKey = !key || ROTATE;
if (newKey) key = randomBytes(32);
if (key.length !== 32) fail(['content/SITE_KEY.txt is damaged. Restore it, or use --rotate for a new key.']);
await writeFile(KEY_FILE, key.toString('base64') + '\n');
const salt = randomBytes(16);
const lock = encrypt(deriveKey(pass, salt, ITER), key);

// ---------- 4. encrypt ----------
await mkdir(FILES, { recursive: true });
const manifest = {}; const keep = new Set(); let written = 0, removed = 0, bytes = 0;
for (const rel of [...files].sort()) {
  const buf = await readFile(join(CONTENT, rel));
  if (!buf.length) fail([`content/${rel} is empty`]);
  const id = createHmac('sha256', key).update(rel).update('\0').update(buf).digest('hex').slice(0, 32);
  keep.add(id + '.bin'); bytes += buf.length;
  if (!existsSync(join(FILES, id + '.bin'))) {
    const { iv, ct } = encrypt(key, buf);
    await writeFile(join(FILES, id + '.bin'), Buffer.concat([iv, ct])); written++;
  }
  manifest[rel] = { id, type: MIME[extname(rel).toLowerCase()], size: buf.length };
}
for (const f of await readdir(FILES)) if (f.endsWith('.bin') && !keep.has(f)) { await unlink(join(FILES, f)); removed++; }
const { iv, ct } = encrypt(key, Buffer.from(JSON.stringify({ trip, manifest })));
await writeFile(BUNDLE, JSON.stringify({ v: 1, kdf: { name: 'PBKDF2', hash: 'SHA-256', iter: ITER, salt: salt.toString('base64') }, lock: { iv: lock.iv.toString('base64'), ct: lock.ct.toString('base64') }, iv: iv.toString('base64'), ct: ct.toString('base64') }));
console.log(`  ✓ Encrypted ${files.size} files (${written} new, ${removed} removed, ${(bytes / 1048576).toFixed(1)} MB)`);
if (newKey) console.log('  ! New key in use: run `node tools/site-key.mjs` and update SITE_KEY in Apps Script.');
