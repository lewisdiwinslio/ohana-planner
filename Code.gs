/** @OnlyCurrentDoc */
// ʻOhana sync script. Lives in Extensions > Apps Script of the ʻOhana Google Sheet.
// Run setup() once: it makes a random household key and shows it on the "Setup" tab.
// Deploy > New deployment > Web app: Execute as "Me", Who has access "Anyone". Use the /exec URL in the app.

function setup() {
  const props = PropertiesService.getScriptProperties();
  let key = props.getProperty('KEY');
  if (!key) {
    key = Utilities.getUuid().replace(/-/g, '').slice(0, 20);
    props.setProperty('KEY', key);
  }
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  let sh = ss.getSheetByName('Setup');
  if (!sh) sh = ss.insertSheet('Setup', 0);
  sh.clear();
  sh.getRange('A1:B3').setValues([
    ['Household key', key],
    ['Where it goes', 'ʻOhana app > Settings > Household key (same on both phones)'],
    ['Note', 'Keep this private. Delete the KEY script property and run setup() again to make a new one.']
  ]);
  sh.setColumnWidth(1, 140); sh.setColumnWidth(2, 420);
  sheet_();
}

function doPost(e) {
  let body;
  try { body = JSON.parse(e.postData.contents); } catch (err) { return out_({ error: 'bad request' }); }
  const key = PropertiesService.getScriptProperties().getProperty('KEY');
  if (!key || !body || body.key !== key) return out_({ error: 'wrong key' });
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
