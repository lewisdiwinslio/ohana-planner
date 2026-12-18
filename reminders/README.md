# ʻOhana reminders

A Cloudflare Worker that sends Web Push notifications to the ʻOhana app on both phones.

- **Cron:** every 10 minutes it reads the household data from the Google Apps Script sync and works out what's due.
  - Routines that are due and not yet checked off. Default times: Morning 8:00, Midday 12:00, Afternoon 3:00, Evening 6:00, Bedtime 9:00, Any time 9:00. A routine's exact time wins.
  - Medication still not done after 60 minutes gets a second nudge.
  - Plans with a start time get a reminder 30 minutes before.
  - Who gets it: personal routines go to that person. Dog and household tasks go to the person they're assigned to, or to whoever is home.
- **Setup:** one KV namespace bound as `REM`, plus a cron trigger `*/10 * * * *`. There are no secrets to paste. VAPID keys are made on first use, and the household key is checked against the sync script when a phone turns reminders on.
- **Endpoints:** `/vapid`, `/subscribe`, `/unsubscribe`, `/test`, `/done` (the signed "Mark done" action from a notification), and `/run` (runs a check now).
