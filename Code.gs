// ʻOhana sync script. Paste into Extensions > Apps Script of a Google Sheet.
// 1) Change SECRET to a long phrase only the two of you know (same phrase goes in the app's Settings).
// 2) Deploy > New deployment > Web app: Execute as "Me", Who has access "Anyone". Copy the /exec URL.
const SECRET = 'CHANGE-ME-to-a-long-phrase';

function doPost(e) {
  let body;
  try { body = JSON.parse(e.postData.contents); } catch (err) { return out_({ error: 'bad request' }); }
  if (!body || body.key !== SECRET) return out_({ error: 'wrong key' });
  const lock = LockService.getScriptLock();
  lock.waitLock(25000);
  try {
    const sh = sheet_();
    const values = sh.getDataRange().getValues();
    const rowOf = {};
    for (let i = 1; i < values.length; i++) rowOf[values[i][0]] = i + 1;
    const now = Date.now();
    (body.items || []).forEach(function (it) {
      if (!it || !it.id) return;
      const r = rowOf[it.id];
      if (r) {
        try {
          const old = JSON.parse(values[r - 1][4]);
          if ((old.updatedAt || 0) > (it.updatedAt || 0)) return; // keep the newer edit
        } catch (err) {}
      }
      const row = [it.id, it.type || '', now, it.deleted ? 1 : 0, JSON.stringify(it)];
      if (r) sh.getRange(r, 1, 1, 5).setValues([row]);
      else { sh.appendRow(row); rowOf[it.id] = sh.getLastRow(); }
    });
    SpreadsheetApp.flush();
    const since = Number(body.since || 0);
    const items = sh.getDataRange().getValues().slice(1)
      .filter(function (r) { return Number(r[2]) >= since; })
      .map(function (r) { return JSON.parse(r[4]); });
    return out_({ items: items, serverTime: now });
  } finally {
    lock.releaseLock();
  }
}

function doGet() { return out_({ ok: true, app: 'ʻOhana' }); }

function sheet_() {
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  let sh = ss.getSheetByName('Items');
  if (!sh) { sh = ss.insertSheet('Items'); sh.appendRow(['id', 'type', 'serverAt', 'deleted', 'json']); sh.setFrozenRows(1); }
  return sh;
}

function out_(o) {
  return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON);
}
