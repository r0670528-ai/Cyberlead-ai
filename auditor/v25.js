'use strict';

const seedInputs = ['seed-google', 'seed-microsoft', 'seed-yandex'].map(byId);
const warmInputs = ['warm-active', 'warm-pause', 'warm-last', 'warm-target', 'warm-bounce'].map(byId);
const copyInput = byId('shield-copy');
let copyReport = null;
let inspectedIndex = null;
let pilotApproved = false;
let agencyLogo = '';


function resetSeeds() {
  pilotApproved = false;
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

function pilotPacing() {
  const plan = campaignPlan();
  const [activeDays, pauseDays, lastDaily, target] = warmInputs.map(input => input.valueAsNumber);
  const observed = observedBounce();
  const warmup = warmInputs.every(input => input.validity.valid) &&
    SpamShield.warmupReadiness({ activeDays, pauseDays, lastDaily, target, maxBounce: observed ?? 0 });
  const withinLimit = Boolean(plan.capacity && warmup && plan.dailyLimit <= warmup.limit);
  // Before the first measurement the score reflects list quality and the
  // configured target. Pilot approval always needs measured warmup evidence.
  const hold = !plan.capacity || !warmup || plan.dailyLimit > target || (observed !== null && !withinLimit);
  return { plan, warmup, target, withinLimit, hold };
}

function currentReadiness(pacing = pilotPacing()) {
  const extra = ['dry-template','snippet-subject'].map(id=>byId(id).value.trim()).filter(Boolean);
  const needsRender = extra.some(text=>/{{|}}/.test(text));
  const flagged = needsRender ? !dryResults?.clean : extra.some(text=>{
    const report = SpamShield.analyzeCopy(text);
    return !report.words || report.score > 0;
  });
  const sender = byId('dns-domain').value.trim();
  const dns = globalThis.lastSendingAudit;
  const senderHold = sender && (dns?.host !== Audit.domain(sender) || dns?.verdict !== 'ok');
  return Shield.readiness(state.rows, flagged ? null : copyReport, exportsPaused() || campaignHeld() || senderHold || pacing.hold);
}

function updateDiagnostics() {
  const pacing = pilotPacing();
  const { plan, warmup, target } = pacing;
  byId('warm-result').textContent = warmup ? warmup.limit + ' campaign emails per mailbox/day · ' + warmup.label : 'Enter valid warmup values.';
  const seeds = seedInputs.map(({ value }) => value);
  const audit = globalThis.lastSendingAudit;
  const dns = audit?.host === Audit.domain(byId('dns-domain').value.trim()) ? audit : null;
  const result = SpamShield.launchReadiness({ ready: exportsPaused() ? 0 : plan.ready, dns, copy: copyReport, warmup, target, seeds });
  result.checks.push({ label: 'Observed bounce rate below 2%', pass: observedBounce() !== null && !campaignHeld() });
  const metric = currentReadiness(pacing);
  result.checks.push(
    { label: 'Campaign Planner daily limit within warmup guidance', pass: pacing.withinLimit },
    { label: 'Mailbox evidence for every Ready row', pass: metric.ready > 0 && metric.verified === metric.ready },
    { label: 'Live MX confirmed for every Ready row', pass: metric.ready > 0 && metric.checked === metric.ready },
    { label: 'No copy or opener risk triggers', pass: metric.cleanCopy }
  );
  byId('readiness-value').textContent = metric.score + '%';
  byId('readiness').style.setProperty('--ready', metric.score + '%');
  byId('readiness').title = format(metric.ready) + ' Ready / ' + format(state.rows.length) +
    ' imported · ' + format(metric.checked) + ' live MX checks passed · ' +
    (metric.cleanCopy ? 'clean copy' : 'copy missing or flagged') +
    '. Each Ready row earns 45 points for hygiene, 15 for verification, 25 for live MX and 15 for clean copy. Export holds, invalid pacing, exceeding the target or measured warmup limit, and pending or failed sender checks reset the score.';
  byId('agency-score').textContent = (state.rows.length ? metric.score : '—') + ' / 100';
  result.approved = result.checks.every(check => check.pass);
  pilotApproved = result.approved;
  byId('approval-help').hidden = pilotApproved;
  globalThis.refreshFlight?.();
  byId('seed-count').textContent = seeds.filter(s => s === 'inbox').length + ' of 3 inboxes reached';
  const badge = byId('launch-approval');
  badge.textContent = result.approved ? 'Approved for pilot' : 'Review required';
  badge.className = 'status-badge ' + (result.approved ? 'ready' : 'manual-review');
  byId('launch-checks').replaceChildren(...result.checks.map(({ label, pass }) => {
    const item = document.createElement('li');
    item.textContent = (pass ? '✓ ' : '○ ') + label;
    if (pass) item.className = 'check-pass';
    return item;
  }));

  const risk = !copyReport?.words ? 'Add copy in AI Signal & Opener Guard.' : !dns ? 'Check your sending domain above.' :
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

function changedCopy(sourceIndex = null) {
  inspectedIndex = sourceIndex;
  resetSeeds();
  byId('spin-result').hidden = true;
  byId('spin-output').value = '';
  status('spin-status', '');
  showCopyReport();
  globalThis.refreshSnippet?.();
  updateDiagnostics();
}
copyInput.addEventListener('input', () => changedCopy());
byId('dry-template').addEventListener('input',()=>{ resetSeeds(); updateDiagnostics(); });
byId('shield-sample').addEventListener('click', () => {
  copyInput.value = 'Hi Riley,\n\nQuick question: would you be open to a quick chat? We can offer a free audit and guarantee a 100% improvement.\n\nThanks,\nAlex';
  changedCopy();
});
byId('spin-build').addEventListener('click', () => {
  const text = copyInput.value.trim();
  if (!text) { copyInput.focus(); return; }
  const { value, replacements, generic } = SpamShield.makeSpintax(text);
  byId('spin-output').value = value;
  byId('spin-result').hidden = false;
  status('spin-status', (generic ? 'High-risk or incomplete text replaced with a neutral draft. ' : '') +
    replacements + ' phrase groups. Check the message and variable names before sending.');
});
byId('spin-copy').addEventListener('click', () => copyText(byId('spin-output').value, 'spin-status', 'spin-output'));
for (const input of warmInputs) input.addEventListener('input', updateDiagnostics);
for (const input of seedInputs) input.addEventListener('change', () => {
  byId('seed-note').textContent = 'Observed results apply to these specific test messages.';
  updateDiagnostics();
});
byId('dns-domain').addEventListener('input', () => {
  globalThis.lastSendingAudit = null;
  byId('dns-results').replaceChildren();
  status('dns-status','');
  globalThis.renderThreat?.();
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
  byId('report-download').disabled = byId('report-print').disabled = !count || exportsPaused();
  const ready = campaignRows().length;
  byId('export-count').textContent = format(ready) + ' Ready for ' + PLATFORM_NAMES[byId('platform').value];

}

const agencyDraftKey = 'cyberlead:agency-blocklist:v25:draft';
let agencyJob = 0;
function agencyPending(pending) {
  state.agencyPending = pending;
  byId('agency-block-cancel').hidden = !pending;
  updateExportButtons();
  renderWorkspaceState();
}
function stageAgencyDraft() {
  agencyJob++;
  agencyPending(true);
  try {
    saveLocal(agencyDraftKey,agencyField.value);
    status('agency-block-status','Draft saved. Merge or replace the global blocklist to resume exports.');
  } catch { status('agency-block-status','Unsaved draft. Free storage before applying.',true); }
}
agencyField.addEventListener('input',stageAgencyDraft);
try {
  const draft = localStorage.getItem(agencyDraftKey);
  if (draft !== null) {
    agencyField.value = draft;
    agencyPending(true);
    status('agency-block-status','Check the unfinished draft before exporting.',true);
  }
} catch { AgencySettings.loadError = true; }
byId('agency-block-cancel').onclick = () => {
  agencyJob++;
  try { localStorage.removeItem(agencyDraftKey); }
  catch { return status('agency-block-status','Unable to remove the draft.',true); }
  agencyField.value = AgencySettings.blocklist.join('\n');
  agencyPending(false);
  status('agency-block-status','Previous list retained.');
};
function saveAgencyBlocklist(replace) {
  try {
    if (AgencySettings.loadError && !replace) throw Error('Cannot merge an unreadable saved list. Restore a backup before replacing it.');
    const incoming = Audit.blocklistEntries(agencyField.value);
    const entries = Audit.mergeBlocklist(AgencySettings.blocklist,incoming,replace);
    if (replace) {
      const next = new Set(entries);
      const removed = AgencySettings.blocklist.filter(value => !next.has(value)).length;
      if (!confirm('Replace the agency list for every workspace? ' + removed + ' entries will be removed.')) return;
    }
    agencyJob++;
    AgencySettings.save(entries);
    localStorage.removeItem(agencyDraftKey);
    agencyField.value = entries.join('\n');
    agencyPending(false);
    rerun();
    if (!state.input) renderWorkspaceState();
    status('agency-block-status', format(entries.length) + ' entries saved across workspaces in this browser.');
  } catch (error) { status('agency-block-status', storageError(error), true); }
}
byId('agency-block-save').addEventListener('click', () => saveAgencyBlocklist(false));
byId('agency-block-replace').addEventListener('click', () => saveAgencyBlocklist(true));
byId('agency-block-file').addEventListener('change', async (event) => {
  const [file] = event.target.files;
  event.target.value = '';
  if (!file) return;
  const job = ++agencyJob;
  const priorDraft = state.agencyPending ? agencyField.value : '';
  agencyPending(true);
  try {
    if (file.size > 1000000) throw new Error('Choose a CSV or TXT file under 1 MB.');
    const text = await file.text();
    if (job !== agencyJob) return;
    const values = Audit.readSuppression(text, file.name);
    const { emails, domains } = Audit.suppression(values);
    if (!emails.size && !domains.size) throw new Error('No email addresses or domains found.');
    // Keep saved entries separate so Replace can remove them after confirmation.
    agencyField.value = [priorDraft.trim(), ...emails, ...domains].filter(Boolean).join('\n');
    stageAgencyDraft();
  } catch (error) { if (job === agencyJob) status('agency-block-status', error.message, true); }
});
window.addEventListener('storage', (event) => {
  if (event.key === agencyDraftKey) {
    if (event.newValue !== null) {
      agencyField.value = event.newValue;
      status('agency-block-status','Global draft changed in another tab. Review before exporting.',true);
    } else agencyField.value = AgencySettings.blocklist.join('\n');
    agencyPending(event.newValue !== null);
    return;
  }
  if (event.key === PRIVATE_FILTER_KEY + (profileId || 'default') || event.key === draftKey() || event.key === null) {
    try {
      const entries = JSON.parse(localStorage.getItem(PRIVATE_FILTER_KEY + (profileId || 'default')) ?? (event.key ? '[]' : 'null'));
      if (!Array.isArray(entries) || entries.some(value => typeof value !== 'string')) throw new Error();
      stopJob++;
      state.pastedStop = Audit.blocklistEntries(entries.join('\n'));
      state.importedStop = [];
      state.loadingStop = state.stopError = false;
      byId('suppression-text').value = entries.join('\n');
      draftMode(false);
      const draft = localStorage.getItem(draftKey());
      if (draft !== null) showDraft(draft,'Unfinished edit in another tab.');
      else status('list-save-status','');
      byId('clear-suppression').hidden = true;
      status('suppression-status', 'Client suppression updated from another tab.');
    } catch {
      state.workspaceError = true;
      status('storage-warning', 'The saved suppression list is unavailable. Reopen a valid workspace before export.', true);
    }
    if (state.input) rerun();
    else renderWorkspaceState();
    return;
  }
  if (event.key !== 'cyberlead:agency-blocklist:v25' && event.key !== null) return;
  try {
    const entries = JSON.parse(event.newValue ?? '[]');
    if (!Array.isArray(entries) || entries.some((value) => typeof value !== 'string')) throw new Error();
    AgencySettings.blocklist = Audit.blocklistEntries(entries.join('\n'));
    AgencySettings.loadError = false;
    if (state.input) rerun();
    else renderWorkspaceState();
    agencyField.value = entries.join('\n');
  } catch {
    AgencySettings.loadError = true;
    if (state.input) rerun();
    else renderWorkspaceState();
    status('agency-block-status', 'Could not read the agency blocklist from another tab.', true);
  }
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
    if (event.target.files[0] !== file) return;
    agencyLogo = reader.result;
    status('report-status', 'Logo ready for the client report.');
  };
  reader.onerror = () => {
    if (event.target.files[0] === file) status('report-status', 'The logo could not be read.', true);
  };
  reader.readAsDataURL(file);
});

function clientReport() {
  const escape = (value) => String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
  const name = escape(byId('agency-brand').value.trim() || 'Outbound Audit');
  const {score} = currentReadiness();
  const summary = ['Ready', 'Manual Review', 'Excluded'].map((label) =>
    '<tr><th scope="row">' + label + '</th><td>' + format(state.counts[label] ?? 0) + '</td></tr>').join('');
  const groups = new Map();
  for (const row of state.rows) {
    for (const reason of row.reasons) groups.set(reason, (groups.get(reason) ?? 0) + 1);
  }
  const reasons = [...groups].sort((a, b) => b[1] - a[1]).map(([reason, count]) =>
    '<tr><th scope="row">' + escape(reason) + '</th><td>' + format(count) + '</td></tr>').join('');
  const policy = "default-src 'none'; base-uri 'none'; form-action 'none'; img-src data:; style-src 'sha256-K2Ap0ZAsMd822phGgoF3VfRZzK2fPi57JknnyBruzTQ='";
  return '<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="' + policy +
    '"><meta name="viewport" content="width=device-width"><title>' + name +
    ' · Pre-Flight Report</title><style>body{font:16px/1.5 system-ui;color:#241d17;max-width:760px;margin:40px auto;padding:0 20px}h1{line-height:1.1}h2{margin-top:2rem}header{border-bottom:2px solid #ba670b;padding-bottom:16px}img{max-width:170px;max-height:68px;object-fit:contain}strong{font-size:2rem}table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid #e9ded1;text-align:left;padding:8px}th{font-weight:500}tr{break-inside:avoid}@media print{body{margin:0;padding:0}}</style><header>' +
    (agencyLogo ? '<img src="' + escape(agencyLogo) + '" alt="Agency logo">' : '') + '<p>' + name +
    '</p><h1>Pre-Flight Report</h1><p>' + escape(new Date().toLocaleDateString('en-US')) + '</p></header><main><h2>Audit readiness</h2><p><strong>' +
    score + '%</strong> · Each Ready row earns 45 points for hygiene, 15 for verification, 25 for live MX and 15 for clean copy. Total divided by all rows. Export holds or a pending or failed sender check reset the score.</p><table>' + summary + '</table><h2>Review and exclusion reasons</h2>' +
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

globalThis.refreshV25 = () => {
  // Manually edited drafts belong to the workspace. Imported copy belongs to its source row.
  const source = state.rows[inspectedIndex];
  // A textarea normalizes CRLF on assignment, even when the CSV preserves it.
  if (inspectedIndex !== null && (!source || source.status === 'Excluded' ||
      source.data.opener.replace(/\r\n?/g, '\n') !== copyInput.value)) {
    copyInput.value = '';
    changedCopy();
  } else updateDiagnostics();
  refreshAgency();
  globalThis.refreshPro?.();
};
for (const id of ['roi-credit', 'roi-cost']) byId(id).addEventListener('input', renderEstimate);
byId('provider-filter').addEventListener('change', globalThis.refreshV25);
renderEstimate();
globalThis.refreshV25();
