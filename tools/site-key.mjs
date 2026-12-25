#!/usr/bin/env node
// Prints the site key for the Apps Script property SITE_KEY. Treat it like the passphrase.
import { passphrase, readBundle, openBundle } from './lib.mjs';

const bundle = readBundle();
if (!bundle) { console.error('\n✖ No docs/data/bundle.json. Run `node tools/build.mjs` first.\n'); process.exit(1); }
try {
  const { key } = openBundle(bundle, passphrase());
  console.log(`\nSITE_KEY (paste into Apps Script → Project Settings → Script properties):\n\n${key.toString('base64')}\n`);
} catch { console.error('\n✖ That isn\'t the passphrase of the current build.\n'); process.exit(1); }
