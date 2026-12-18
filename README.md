# ʻOhana

A shared planner for Daynhi & Eisha: meals and groceries, routines for anyone (walks, feeding, medications, activities, chores; for either of you, Nani, Chully or the household), time away from home, and to-dos.
It runs in the phone's browser and can be installed to the Home Screen. It works offline and needs no Claude account to use.

## Setup (about 10 minutes)

1. **Sync sheet.** Create a Google Sheet (e.g. "ʻOhana data"). Open Extensions > Apps Script, delete what's there, and paste in `Code.gs`.
   Change `SECRET` to a long phrase only the two of you know. Save.
2. **Deploy.** Deploy > New deployment > type **Web app**. Set Execute as **Me** and Who has access to **Anyone**. Authorize, then copy the URL that ends in `/exec`.
3. **Host the app.** Create a GitHub repo (e.g. `ohana`) and upload `index.html`, `manifest.json`, `sw.js`, `icon.svg`, `icon-192.png` and `icon-512.png`.
   Under Settings > Pages, choose to deploy from the `main` branch.
4. **On each phone,** open the Pages link. Tap ⚙︎, pick your name, then paste the `/exec` URL and the secret phrase. Tap **Save and sync**.
   Add it to the Home Screen: on Android use Chrome's menu > Add to Home screen, and on iPhone use Safari's Share > Add to Home Screen.

If you later change `Code.gs`, use Deploy > Manage deployments > Edit > New version so the URL stays the same.

## How it works
- Every change is saved on the phone first, then synced through the Sheet (one row per item). Sync runs on open, every 45 seconds, and from ⟳.
- When one of you is away, "Usually done by" dog tasks move to whoever is home. If you're both away, the app shows **Sitter needed**.
- Meals > **Copy for Claude** is optional: it copies the week's plan and grocery list so you can paste them into Claude.
- Settings > **Download a backup** saves everything as JSON.
