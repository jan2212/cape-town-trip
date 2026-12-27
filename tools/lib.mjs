// Shared by build.mjs, site-key.mjs and check.mjs.
import { readFileSync, existsSync } from 'node:fs';
import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const CONTENT = join(ROOT, 'content');
export const DATA = join(ROOT, 'docs', 'data');
export const BUNDLE = join(DATA, 'bundle.json');
export const PASS_FILE = join(CONTENT, 'PASSPHRASE.txt');
export const KEY_FILE = join(CONTENT, 'SITE_KEY.txt');

// Capitals, spaces and punctuation don't count, so it is easy to type on a phone. app.js does the same.
export const normalPass = (p) => p.toLowerCase().replace(/[^a-z0-9]/g, '');
export function passphrase() {
  const p = normalPass(process.env.SITE_PASSPHRASE || (existsSync(PASS_FILE) ? readFileSync(PASS_FILE, 'utf8') : ''));
  if (p.length < 12) {
    console.error('\n✖ No passphrase. Put one (12+ characters) in content/PASSPHRASE.txt or SITE_PASSPHRASE.\n');
    process.exit(1);
  }
  return p;
}
export const deriveKey = (pass, salt, iter) => pbkdf2Sync(pass, salt, iter, 32, 'sha256');
export function encrypt(key, buf) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  return { iv, ct: Buffer.concat([c.update(buf), c.final(), c.getAuthTag()]) };
}
export function decrypt(key, iv, ct) {
  const d = createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
}
export const readBundle = () => (existsSync(BUNDLE) ? JSON.parse(readFileSync(BUNDLE, 'utf8')) : null);
// The site key encrypts everything and is also held by Apps Script. The password only unlocks the site key (bundle.lock),
// so changing the password doesn't affect Google sign-in or phones that are already signed in.
export function openBundle(bundle, pass) {
  const passKey = deriveKey(pass, Buffer.from(bundle.kdf.salt, 'base64'), bundle.kdf.iter);
  const key = decrypt(passKey, Buffer.from(bundle.lock.iv, 'base64'), Buffer.from(bundle.lock.ct, 'base64'));
  return { key, data: JSON.parse(decrypt(key, Buffer.from(bundle.iv, 'base64'), Buffer.from(bundle.ct, 'base64'))) };
}
