'use strict';

const workspaceViews = Object.freeze({ audit: 'audit-pane', diagnostics: 'diagnostic-pane', 'agency-tools': 'agency-pane' });
const seedInputs = ['seed-google', 'seed-microsoft', 'seed-yandex'].map(byId);
const warmInputs = ['warm-active', 'warm-pause', 'warm-last', 'warm-target', 'warm-bounce'].map(byId);
const copyInput = byId('shield-copy');
let copyReport = null;
let agencyLogo = '';
let sendingWebhook = false;

function navigateWorkspace() {
  const hash = location.hash.slice(1);
  const view = Object.hasOwn(workspaceViews, hash) ? hash : 'audit';
  for (const [key, id] of Object.entries(workspaceViews)) byId(id).hidden = key !== view;
  for (const link of document.querySelectorAll('[data-view]')) {
    if (link.dataset.view === view) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  window.scrollTo({ top: 0, behavior: 'instant' });
}
window.addEventListener('hashchange', navigateWorkspace);
for (const link of document.querySelectorAll('[data-view]')) {
  link.addEventListener('click', () => {
    if (location.hash === link.hash) navigateWorkspace();
  });
}

function resetSeeds() {
  if (seedInputs.some(({ value }) => value)) {
    for (const input of seedInputs) input.value = '';
    byId('seed-note').textContent = 'Retest after changing the campaign copy or sending domain.';
  }
}

function showCopyReport() {
  const text = copyInput.value.trim();
  copyReport = text ? SpamShield.analyzeCopy(text) : null;
  byId('copy-risk').textContent = copyReport ? copyReport.score + ' / 10' : '— / 10';
  const highlight = byId('copy-highlight');
  highlight.replaceChildren();
  highlight.hidden = !copyReport;
  if (copyReport) {
    let offset = 0;
    for (const match of copyReport.matches) {
      const mark = document.createElement('mark');
      mark.textContent = match.text;
      mark.title = match.label + ' (+' + match.weight + ')';
      highlight.append(text.slice(offset, match.index), mark);
      offset = match.index + match.text.length;
    }
    highlight.append(text.slice(offset));
    byId('copy-stats').textContent = copyReport.words + ' words · ' + copyReport.matches.length + ' flagged phrases' +
      (copyReport.signals.length ? ' · ' + copyReport.signals.join(' · ') : '');
  } else {
    byId('copy-stats').textContent = 'Aim for under 90 words. Highlighted phrases carry risk points.';
  }
}

function updateDiagnostics() {
  const [activeDays, pauseDays, lastDaily, target, maxBounce] = warmInputs.map(({ valueAsNumber }) => valueAsNumber);
  const warmup = warmInputs.every((input) => input.validity.valid) && SpamShield.warmupReadiness({ activeDays, pauseDays, lastDaily, target, maxBounce });
  byId('warm-result').textContent = warmup ? warmup.limit + ' campaign emails per mailbox/day · ' + warmup.label : 'Enter valid warmup values.';
  const seeds = seedInputs.map(({ value }) => value);
  const audit = globalThis.lastSendingAudit;
  const dns = audit?.host === Audit.domain(byId('dns-domain').value.trim()) ? audit : null;
  const result = SpamShield.launchReadiness({ ready: exportsPaused() ? 0 : campaignRows().length, dns, copy: copyReport, warmup, target, seeds });
  const badge = byId('launch-approval');
  badge.textContent = result.approved ? 'Approved for pilot' : 'Review required';
  badge.className = 'status-badge ' + (result.approved ? 'ready' : 'manual-review');
  byId('launch-checks').replaceChildren(...result.checks.map(({ label, pass }) => {
    const item = document.createElement('li');
    item.textContent = (pass ? '✓ ' : '○ ') + label;
    if (pass) item.className = 'check-pass';
    return item;
  }));

  const risk = !copyReport?.words ? 'Add copy to estimate risk.' : !dns ? 'Run a sender DNS check in CSV Audit.' :
    dns.verdict !== 'ok' || copyReport.score >= 4 ? 'Elevated modeled risk. Review sender DNS and copy.' :
      'Lower modeled risk. Verify placement with a live test.';
  byId('placement-outlook').replaceChildren(...['Google Workspace', 'Microsoft 365'].flatMap((name, index) => {
    const term = document.createElement('dt');
    const detail = document.createElement('dd');
    term.textContent = name;
    detail.textContent = seeds[index] === 'spam' ? 'Seed observed: Spam. Review before launch.' :
      seeds[index] === 'missing' ? 'Seed observed: Not received. Check the sending logs and retest.' :
      seeds[index] === 'inbox' ? 'Seed observed: Inbox. ' + risk : risk;
    return [term, detail];
  }));
}

function changedCopy() {
  resetSeeds();
  byId('spin-result').hidden = true;
  showCopyReport();
  updateDiagnostics();
}
copyInput.addEventListener('input', changedCopy);
byId('shield-sample').addEventListener('click', () => {
  copyInput.value = 'Hi Riley,\n\nQuick question: would you be open to a quick chat? We can offer a free audit and guarantee a 100% improvement.\n\nThanks,\nAlex';
  changedCopy();
});
byId('spin-build').addEventListener('click', () => {
  const text = copyInput.value.trim();
  if (!text) { copyInput.focus(); return; }
  const { value, replacements } = SpamShield.makeSpintax(text);
  byId('spin-output').value = value;
  byId('spin-result').hidden = false;
  status('spin-status', replacements ? replacements + ' phrase groups. Check compatibility in your campaign platform.' : 'No supported phrases to vary. Try the example to see the syntax.');
});
byId('spin-copy').addEventListener('click', () => copyText(byId('spin-output').value, 'spin-status', 'spin-output'));
for (const input of warmInputs) input.addEventListener('input', updateDiagnostics);
for (const input of seedInputs) input.addEventListener('change', () => {
  byId('seed-note').textContent = 'Observed results apply to these specific test messages.';
  updateDiagnostics();
});
byId('dns-domain').addEventListener('input', () => {
  globalThis.lastSendingAudit = null;
  resetSeeds();
  updateDiagnostics();
});

const agencyField = byId('agency-blocklist');
agencyField.value = AgencySettings.blocklist.join('\n');
if (AgencySettings.loadError) status('agency-block-status', 'The saved list is unreadable. Save a valid list on this device before exporting.', true);
function refreshAgency() {
  const { emails, domains } = Audit.suppression(AgencySettings.blocklist);
  byId('agency-block-count').textContent = format(emails.size + domains.size);
  const count = state.rows.length;
  const score = count ? Math.round((state.counts?.Ready ?? 0) / count * 100) : null;
  byId('agency-score').textContent = (score ?? '—') + ' / 100';
  byId('report-download').disabled = byId('report-print').disabled = !count || exportsPaused();
  const ready = campaignRows().length;
  byId('hook-count').textContent = format(ready) + ' Ready';
  byId('hook-send').disabled = sendingWebhook || !ready || exportsPaused() || state.input?.sample;
  byId('hook-json').disabled = !ready || exportsPaused();
}

function saveAgencyBlocklist() {
  try {
    const { emails, domains } = Audit.suppression(tokensFromText(agencyField.value));
    const entries = [...emails, ...domains];
    AgencySettings.save(entries);
    agencyField.value = entries.join('\n');
    rerun();
    refreshAgency();
    status('agency-block-status', format(entries.length) + ' entries saved across workspaces in this browser.');
  } catch (error) { status('agency-block-status', storageError(error), true); }
}
byId('agency-block-save').addEventListener('click', saveAgencyBlocklist);
byId('agency-block-file').addEventListener('change', async (event) => {
  const [file] = event.target.files;
  event.target.value = '';
  if (!file) return;
  try {
    if (file.size > 1000000) throw new Error('Choose a CSV or TXT file under 1 MB.');
    const text = await file.text();
    const parsed = csvEngine.parse(text, { skipEmptyLines: 'greedy' });
    const values = /\.csv$/i.test(file.name) && !parsed.errors.length ?
      parsed.data.flatMap((row) => row.filter((cell) => !/^(?:[-a-z\s]+ )?(?:email(?: address)?|domain|website|company domain|do not contact)$/i.test(cell.trim()))) :
      tokensFromText(text);
    const { emails, domains } = Audit.suppression(values);
    if (!emails.size && !domains.size) throw new Error('No email addresses or domains found.');
    agencyField.value = [agencyField.value.trim(), ...emails, ...domains].filter(Boolean).join('\n');
    status('agency-block-status', 'Imported into the editor. Select Save global blocklist to apply.');
  } catch (error) { status('agency-block-status', error.message, true); }
});
window.addEventListener('storage', (event) => {
  if (event.key !== 'cyberlead:agency-blocklist:v25' && event.key !== null) return;
  try {
    const entries = JSON.parse(event.newValue ?? '[]');
    if (!Array.isArray(entries) || entries.some((value) => typeof value !== 'string')) throw new Error();
    AgencySettings.blocklist = entries;
    AgencySettings.loadError = false;
    rerun();
    refreshAgency();
    agencyField.value = entries.join('\n');
  } catch { status('agency-block-status', 'Could not read the agency blocklist from another tab.', true); }
});

byId('agency-logo').addEventListener('change', (event) => {
  const [file] = event.target.files;
  agencyLogo = '';
  if (!file) return;
  if (file.size > 512000 || !['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
    event.target.value = '';
    status('report-status', 'Choose a PNG, JPG or WebP image under 500 KB.', true);
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    if (event.target.files[0] === file) agencyLogo = reader.result;
    status('report-status', 'Logo ready for the client report.');
  };
  reader.onerror = () => status('report-status', 'The logo could not be read.', true);
  reader.readAsDataURL(file);
});

function clientReport() {
  const escape = (value) => String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
  const name = escape(byId('agency-brand').value.trim() || 'Outbound Audit');
  const score = Math.round((state.counts.Ready ?? 0) / state.rows.length * 100);
  const summary = ['Ready', 'Manual Review', 'Excluded'].map((label) =>
    '<tr><th scope="row">' + label + '</th><td>' + format(state.counts[label] ?? 0) + '</td></tr>').join('');
  const groups = new Map();
  for (const row of state.rows) {
    for (const reason of row.reasons) groups.set(reason, (groups.get(reason) ?? 0) + 1);
  }
  const reasons = [...groups].sort((a, b) => b[1] - a[1]).map(([reason, count]) =>
    '<tr><th scope="row">' + escape(reason) + '</th><td>' + format(count) + '</td></tr>').join('');
  return '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>' + name +
    ' · Pre-Flight Report</title><style>body{font:16px/1.5 system-ui;color:#241d17;max-width:760px;margin:40px auto;padding:0 20px}h1{line-height:1.1}h2{margin-top:2rem}header{border-bottom:2px solid #ba670b;padding-bottom:16px}img{max-width:170px;max-height:68px;object-fit:contain}strong{font-size:2rem}table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid #e9ded1;text-align:left;padding:8px}th{font-weight:500}tr{break-inside:avoid}@media print{body{margin:0;padding:0}}</style><header>' +
    (agencyLogo ? '<img src="' + escape(agencyLogo) + '" alt="Agency logo">' : '') + '<p>' + name +
    '</p><h1>Pre-Flight Report</h1><p>' + escape(new Date().toLocaleDateString('en-US')) + '</p></header><main><h2>Audit readiness</h2><p><strong>' +
    score + '%</strong> · Ready rows divided by all uploaded rows. Readiness measures pre-flight checks.</p><table>' + summary + '</table><h2>Review and exclusion reasons</h2>' +
    (reasons ? '<table>' + reasons + '</table>' : '<p>No review or exclusion reasons were recorded.</p>') +
    '<h2>Clay model</h2><p>' + escape(byId('estimate').textContent) + '</p><p>' + escape(byId('roi-result').textContent) + '</p></main></html>';
}

byId('report-download').addEventListener('click', () => {
  downloadBlob(new Blob([clientReport()], { type: 'text/html;charset=utf-8' }), 'pre-flight-report.html');
  status('report-status', 'Client report downloaded.');
});
byId('report-print').addEventListener('click', () => {
  const popup = window.open('', '_blank');
  if (!popup) { status('report-status', 'Allow pop-ups or download the HTML report and print to PDF.', true); return; }
  popup.opener = null;
  popup.document.open();
  popup.document.write(clientReport());
  popup.document.close();
  const image = popup.document.querySelector('img');
  if (image && !image.complete) image.decode().catch(() => {}).finally(() => popup.print());
  else popup.print();
});

function webhookPayload() {
  const { headers, data } = Audit.buildExport(campaignRows(), 'instantly', false, 'universal');
  return data.map((fields) => Object.fromEntries(headers.map((key, index) => [key, fields[index]])));
}
function hookSelectionChanged() {
  const clay = byId('hook-kind').value === 'clay';
  byId('hook-token-label').firstChild.textContent = clay ? 'Clay webhook auth token (optional)' : 'Bearer token (optional)';
  byId('hook-relay-label').hidden = !clay;
  byId('hook-confirm').checked = false;
}
byId('hook-kind').addEventListener('change', hookSelectionChanged);
byId('hook-url').addEventListener('input', () => { byId('hook-confirm').checked = false; });
byId('hook-json').addEventListener('click', () => {
  downloadBlob(new Blob([JSON.stringify({ leads: webhookPayload() }, null, 2)], { type: 'application/json' }), 'cyberlead-ready.json');
});
byId('hook-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (sendingWebhook || exportsPaused() || state.input?.sample || !byId('hook-confirm').checked) return;
  let sent = 0;
  try {
    const target = new URL(byId('hook-url').value);
    if (target.protocol !== 'https:' || target.username || target.password || target.hash) throw new Error('Use a valid HTTPS webhook URL without embedded credentials.');
    const clay = byId('hook-kind').value === 'clay';
    if (clay && (target.origin !== 'https://api.clay.com' || !/^\/v3\/sources\/webhook\/[a-z0-9-]{8,200}\/?$/i.test(target.pathname) || target.search)) {
      throw new Error('Use the HTTPS Clay webhook URL copied from your table.');
    }
    const leads = webhookPayload();
    if (!leads.length) throw new Error('No Ready rows are available to send.');
    if (clay && leads.length > 100) throw new Error('The preview sends up to 100 rows per Clay transfer. Use the Clay CSV export for larger lists.');
    const token = byId('hook-token').value.trim();
    const relay = clay ? byId('hook-relay').value.trim() : '';
    const headers = { 'Content-Type': 'application/json' };
    if (token && !relay) headers[clay ? 'x-clay-webhook-auth' : 'Authorization'] = clay ? token : 'Bearer ' + token;
    sendingWebhook = true;
    refreshAgency();

    const send = async (destination, payload, requestHeaders) => {
      const body = JSON.stringify(payload);
      if (new Blob([body]).size > 8000000) throw new Error('Webhook payload exceeds 8 MB. Download the JSON or export a smaller segment.');
      const response = await fetch(destination, {
        method: 'POST', headers: requestHeaders, body, redirect: 'error', credentials: 'omit',
        referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(12000),
      });
      if (!response.ok) throw new Error('Webhook returned HTTP ' + response.status + '. Check the destination and credentials.');
    };

    if (clay) {
      for (const lead of leads) {
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(target.origin + target.pathname.replace(/\/$/, '') + '\n' + lead.Email));
        const key = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
        if (relay) await send('/api/clay-webhook', { url: target.href, lead, token, key }, { ...headers, 'x-preview-access': relay });
        else await send(target, lead, { ...headers, 'x-clay-webhook-idempotency-key': key });
        status('hook-status', format(++sent) + ' of ' + format(leads.length) + ' accepted.');
      }
    } else {
      await send(target, { leads }, headers);
      sent = leads.length;
    }
    status('hook-status', format(sent) + ' Ready records accepted by the destination.');
  } catch (error) {
    const fallback = error instanceof TypeError || error.name === 'TimeoutError'
      ? 'Could not confirm the latest delivery. Check the destination logs and its CORS configuration before retrying, or download the payload.' : error.message;
    status('hook-status', (sent ? format(sent) + ' records confirmed before the error. ' : '') + fallback, true);
  } finally {
    byId('hook-confirm').checked = false;
    sendingWebhook = false;
    refreshAgency();
  }
});

globalThis.refreshV25 = () => { updateDiagnostics(); refreshAgency(); };
for (const id of ['roi-credit', 'roi-cost']) byId(id).addEventListener('input', renderEstimate);
byId('provider-filter').addEventListener('change', globalThis.refreshV25);
navigateWorkspace();
hookSelectionChanged();
renderEstimate();
globalThis.refreshV25();
if (new URLSearchParams(location.search).get('sample') === '1') loadSample(false);
