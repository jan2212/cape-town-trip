# Family trip site

A private, phone-first trip app on GitHub Pages. Everything about the trip is encrypted before it gets here.

> This repo is public. Never put names, emails, the passphrase or the site key in it. `.gitignore` is an allowlist, so `content/` and stray PDFs can't be committed by accident.

**Live site:** <https://jan2212.github.io/cape-town-trip/>

## Update the trip

1. Edit `content/trip.json`, or add files to `content/photos/` and `content/documents/`. A document's file name starts with its id, for example `01-flight-out.pdf`.
2. `node tools/build.mjs` checks and encrypts it, using the password in `content/PASSPHRASE.txt` (capitals and spaces are ignored).
3. `node tools/serve.mjs` previews it at <http://localhost:5501>. Add `?now=2026-12-30T09:00` to see a moment in the trip.
4. `git add -A && git commit -m "Update trip" && git push`. Phones pick it up within a few minutes.

`content/` exists only on the computer that builds the site, so keep a backup.

## Switch on Google sign-in and live location

About 10 minutes, once. Until then the site opens with the password, and location sharing is off.

### 1. Let the family's accounts sign in

`docs/auth.json` reuses the OAuth client from the earlier trip site, because it already allows `https://jan2212.github.io`. In [Google Cloud](https://console.cloud.google.com/auth/audience), open that project, go to **Audience → Test users**, and add each person's Google email.

To use a separate client instead, create an OAuth client ID (Web application) with the JavaScript origins `https://jan2212.github.io` and `http://localhost:5501`, and put its ID in `docs/auth.json`.

### 2. Create the key server

1. At <https://script.google.com>, choose **New project** and paste in all of `apps-script/Code.gs`.
2. In **Project Settings → Script properties**, add:

   | Property | Value |
   |---|---|
   | `CLIENT_ID` | the `googleClientId` from `docs/auth.json` |
   | `SITE_KEY` | the output of `node tools/site-key.mjs` |
   | `PEOPLE` | `email=person` pairs separated by commas, such as `a@example.com=anna,b@example.com=ben`. The person ids are the ones under `people` in `content/trip.json` |

3. Choose **Deploy → New deployment → Web app**. Set *Execute as* to **Me** and *Who has access* to **Anyone**, then approve the permissions.
4. Put the URL ending in `/exec` in `docs/auth.json` as `keyEndpoint`, then commit and push.

### 3. On each phone

Open the live site, sign in, and add it to the home screen. On iPhone, open it from the new icon and sign in once more, because the icon has its own storage. Then tap **Key info → Save everything offline**, and **Map → Share my location**.

## Good to know

- **Location only updates while the app is open on the screen.** Browsers can't track in the background. The map shows how old each position is, and fades it after 30 minutes.
- Only a person's own Google account can post their location. **Stop** deletes their position from the server. Each trail covers today only.
- After changing `Code.gs`, use **Deploy → Manage deployments → Edit → New version**, or the change won't go live.
- **To remove someone or replace a lost phone:** take them out of `PEOPLE`, put a new password in `content/PASSPHRASE.txt`, run `node tools/build.mjs --rotate`, update `SITE_KEY`, and push. Everyone signs in again.
- **To change only the password:** edit `content/PASSPHRASE.txt`, build and push. Google sign-in and signed-in phones carry on working. `content/SITE_KEY.txt` holds the key itself: keep it private and backed up.
- After the trip, run `clearLocations` in the Apps Script editor.
