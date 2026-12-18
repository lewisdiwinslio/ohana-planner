# ʻOhana

A shared planner for Daynhi & Eisha: meals and groceries, routines for anyone (walks, feeding, medications, activities, chores; for either of you, Nani, Chully or the household), time away from home, and to-dos.
It runs in the phone's browser and can be installed to the Home Screen. It works offline and needs no Claude account to use.

## Setup

- **App:** https://lewisdiwinslio.github.io/ohana-planner/ (GitHub Pages from `main`).
- **Sync:** the Google Sheet "ʻOhana data" holds the data. Its Apps Script (`Code.gs`, limited to that one sheet) is deployed as a web app.
- **Household key:** made by `setup()` and shown on the sheet's **Setup** tab. Enter it in the app's Settings on each phone, along with the web app's `/exec` address.
- If you change `Code.gs`, go to Deploy > Manage deployments > Edit > New version, so the address stays the same.

## How it works
- Every change is saved on the phone first, then synced through the Sheet (one row per item). Sync runs on open, every 45 seconds, and from ⟳.
- When one of you is away, "Usually done by" dog tasks move to whoever is home. If you're both away, the app shows **Sitter needed**.
- Meals > **Copy for Claude** is optional: it copies the week's plan and grocery list so you can paste them into Claude.
- Settings > **Download a backup** saves everything as JSON.
