'use strict';

const ACTIVE_PROFILE_KEY = 'cyberlead:active-profile:v31';
const PROFILE_KEY = 'cyberlead:profiles:v2';
const BASELINE_KEY = 'cyberlead:baseline:v2:';
const PRIVATE_FILTER_KEY = 'cyberlead:blocklist:v2:';
const DEFAULT_RULES_KEY = 'cyberlead:rules:v3';
const DEMO_HEADERS = [...SAMPLE_HEADERS, 'Opener', 'Source URL', 'Job Title', 'Contact ID'];
const DEMO_ROWS = [
  ['ava@apex.example', 'AVA', 'Chen', 'Apex Studio LLC', 'apex.example', '', 'Congrats on opening your London office.', '', 'Founder', 'demo-1'],
  ['leo@relay.example', 'Leo', 'Park', 'Relay Labs', 'relay.example', '', Audit.neutralOpener, '', 'Head of Growth', 'demo-2'],
  ['mei@harbor.example', 'Mei', 'Fox', 'Harbor Systems', 'harbor.example', '', '', '', 'CEO', 'demo-3'],
];
const DEMO_STOP = ['mei@harbor.example'];
const fixes = [];
let guidedIndex = 0;
let pendingMapping = null;
let profileId = '';
let compareJob = 0;
let mxJob = null;
let mxApplied = false;
let dryResults = null;

function makeWorkspaceId() {
  return Array.from(crypto.getRandomValues(new Uint32Array(3)), (value) => value.toString(36)).join('-');
}

function campaignRows() {
  const provider = byId('provider-filter').value;
  const platform = byId('platform').value;
  return state.rows.filter(row => Router.eligible(row, platform, provider));
}

function observedBounce() {
  const field = byId('warm-bounce');
  return field.value === '' && !field.validity.badInput ? null : field.valueAsNumber;
}

function campaignHeld() {
  return Shield.bounceHold(observedBounce());
}

function exportsPaused() {
  return Boolean((state.input && !permittedExport('review')) || state.catchError || AgencySettings.loadError || state.agencyPending || state.workspaceError ||
    state.pendingDraft || state.loadingStop || state.stopError || mxJob);
}

function resetWorkspaceImport() {
  mxJob?.abort();
  mxJob = null;
  mxResults.clear();
  mxApplied = false;
  excludedByUser.clear();
  fixes.length = 0;
  guidedIndex = 0;
  byId('guided-fix').onclick = null;
  byId('guided-message').textContent = '';
  byId('dry-output').replaceChildren();
  byId('provider-filter').value = '';
  status('mx-status', '');
  status('sample-status', '');
}

function renderWorkspaceState() {
  invalidateDryRun();
  byId('launch-pack').disabled = !proTools() || exportsPaused() || campaignHeld() || !campaignRows().length;
  byId('review-sample').disabled = exportsPaused() || !state.rows.length;
  byId('save-snapshot').disabled = exportsPaused() || !state.counts?.Ready || state.input?.sample;
  byId('verify-mx').disabled = Boolean(mxJob) || state.loadingStop || state.stopError || !state.rows.some(Shield.mxCandidate);
  byId('cancel-mx').hidden = !mxJob;
  renderGuided();
  globalThis.refreshV25?.();
  globalThis.refreshShell?.();
}

function setPanelDefaults() {
  const guided = document.body.dataset.mode === 'guided';
  byId('mapping-fold').open = guided || !(state.input?.mapping.email >= 0);
  byId('summary-fold').open = guided;
}

function canEditField(key) {
  const mapping = state.input?.mapping;
  return mapping?.[key] >= 0 && Object.keys(mapping).every((other) => other === key || mapping[other] !== mapping[key]);
}

function guidedIssue(row) {
  if (row.status === 'Excluded') return null;
  if (row.evidence?.length && canEditField('opener')) return { row, action: 'opener', reason: row.evidence.join(', '), label: 'Use a neutral opener' };
  if (row.raw.first !== Audit.cleanFirst(row.raw.first) && canEditField('first')) return { row, action: 'first', reason: 'First name casing: ' + row.raw.first, label: 'Apply Title Case' };
  if (row.raw.company !== row.normalizedCompany && row.companyValid && canEditField('company')) return { row, action: 'company', reason: 'Company suffix or spacing: ' + row.raw.company, label: 'Clean the company name' };
  if (row.status === 'Manual Review') return { row, action: 'exclude', reason: row.reasons.join(', '), label: 'Exclude this row' };
  return null;
}

function renderGuided() {
  if (byId('guided').hidden) return;
  const issues = state.rows.map(guidedIssue).filter(Boolean);
  if (state.input?.sample) issues.sort((a, b) => Number(b.action === 'opener') - Number(a.action === 'opener'));
  guidedIndex = issues.length ? guidedIndex % issues.length : 0;
  const issue = issues[guidedIndex];
  byId('guided-step').hidden = !state.input;
  byId('guided-message').textContent = issue
    ? 'Issue ' + (guidedIndex + 1) + ' of ' + issues.length + ' · CSV row ' + (issue.row.index + 2) + ' · ' + issue.reason
    : (state.counts?.Excluded ?? 0) + ' rows excluded by audit rules. No remaining guided fixes.';
  const button = byId('guided-fix');
  button.hidden = !issue;
  button.textContent = issue?.label ?? '';
  button.onclick = issue ? () => repairRow(issue.row, issue.action) : null;
  byId('guided-next').disabled = issues.length < 2;
  byId('guided-undo').disabled = !fixes.length;
}

function repairRow(row, action) {
  if (action === 'exclude') {
    excludedByUser.add(row.index);
    fixes.push(() => excludedByUser.delete(row.index));
  } else {
    if (!canEditField(action)) return;
    const cells = state.input.records[row.index];
    const col = state.input.mapping[action];
    const previous = cells[col];
    const next = action === 'opener' ? Audit.neutralOpener : action === 'first' ? Audit.cleanFirst(previous.trim()) : row.normalizedCompany;
    cells[col] = next;
    const sourceColumn = state.input.mapping.source;
    const clearSource = action === 'opener' && canEditField('source');
    const previousSource = cells[sourceColumn];
    if (clearSource) cells[sourceColumn] = '';
    fixes.push(() => {
      cells[col] = previous;
      if (clearSource) cells[sourceColumn] = previousSource;
    });
  }
  rerun();
  if (byId('guided').hidden && action === 'opener') status('integrity', 'Neutral opener applied. The audit has been refreshed.');
}

function loadIncident(scenario) {
  const rows = DEMO_ROWS.map((row) => [...row]);
  const names = { suppression: 'Opt-outs returned after a merge', template: 'A Clay variable broke', evidence: 'An AI opener lost its source' };
  if (scenario !== 'evidence') rows[0][6] = '';
  if (scenario === 'template') rows[1][6] = 'Hi {{first_name, congratulations on the launch.';
  const suppression = scenario === 'suppression' ? DEMO_STOP : [];
  parseLeadCSV(csvEngine.unparse([[...DEMO_HEADERS, 'Email Status'], ...rows.map(row => [...row, 'verified'])]), names[scenario], { sample: true, suppression });
  byId('scenario-note').textContent = scenario === 'suppression'
    ? 'The merged file brought back an opted-out contact. The blocklist caught it before export.'
    : scenario === 'template' ? 'The opener contains an unclosed merge variable. Try replacing it before export.'
      : 'The opener makes a claim without a source. Try replacing it before export.';
}

function parseStored(key, fallback) {
  const value = localStorage.getItem(key);
  return value ? JSON.parse(value) : fallback;
}

function workspaceProfiles() {
  return parseStored(PROFILE_KEY, []);
}

function readProfile(profile) {
  if (profile?.version !== 2 || typeof profile.name !== 'string' || !profile.name.trim()) throw new Error('Choose a CyberLead v2 JSON profile.');
  const options = profile.options ?? {};
  const defaults = { normalize: true, 'clean-first': true, 'clean-company': true, 'strict-verification': Shield.rules.strictVerification };
  const mapping = Object.fromEntries(Audit.fields.flatMap(({ key }) => {
    const entry = profile.mapping?.[key];
    if (entry === null) return [[key, null]];
    if (entry && typeof entry.header === 'string' && entry.header.length <= 512 && Number.isSafeInteger(entry.occurrence) && entry.occurrence >= 0) {
      return [[key, { header: entry.header, occurrence: entry.occurrence }]];
    }
    return [];
  }));
  const planner = Array.isArray(profile.planner) ? profile.planner : [];
  return {
    version: 2, name: profile.name.trim().slice(0, 80), mapping,
    options: Object.fromEntries(RULE_CHECKBOXES.map((key) => [key, typeof options[key] === 'boolean' ? options[key] : Boolean(defaults[key])])),
    cap: [0, 1, 2, 3].includes(profile.cap) ? profile.cap : 1,
    platform: Object.hasOwn(PLATFORM_NAMES, profile.platform) ? profile.platform : 'instantly',
    companyOnly: profile.companyOnly !== false,
    credits: Number.isFinite(profile.credits) && profile.credits >= 0 ? profile.credits : 3,
    planner: [1, 25, 3].map((value, index) => Number.isSafeInteger(planner[index]) &&
      planner[index] >= 1 && planner[index] <= (index === 2 ? 50 : 50000) ? planner[index] : value),
  };
}

function captureProfile() {
  const name = byId('profile-name').value.trim();
  if (!name) throw new Error('Enter a workspace name.');
  let mapping = pendingMapping ?? {};
  if (state.input && !state.input.sample) {
    const { headers, mapping: active, edited } = state.input;
    mapping = Object.fromEntries([...edited].map((key) => {
      const index = active[key];
      if (index < 0) return [key, null];
      return [key, { header: headers[index], occurrence: headers.slice(0, index).filter((header) => Audit.keyOf(header) === Audit.keyOf(headers[index])).length }];
    }));
  }
  return readProfile({
    version: 2, name, mapping,
    options: Object.fromEntries(RULE_CHECKBOXES.map((key) => [key, byId(key).checked])),
    cap: Number(byId('contact-cap').value), platform: byId('platform').value,
    companyOnly: byId('company-only').checked, credits: byId('credits').valueAsNumber,
    planner: plannerInputs.map((input) => input.valueAsNumber),
  });
}

function applySavedMapping(input) {
  if (!pendingMapping) return;
  for (const { key } of Audit.fields) {
    const entry = pendingMapping[key];
    if (entry === null) {
      Audit.setMapping(input.mapping, key, -1);
      input.edited.add(key);
    } else if (entry) {
      const index = input.headers.flatMap((header, i) => Audit.keyOf(header) === Audit.keyOf(entry.header) ? [i] : [])[entry.occurrence];
      if (index !== undefined) {
        Audit.setMapping(input.mapping, key, index);
        input.edited.add(key);
      }
    }
  }
}

function applyProfile(profile) {
  pendingMapping = profile.mapping;
  byId('profile-name').value = profile.name;
  for (const key of RULE_CHECKBOXES) byId(key).checked = profile.options[key];
  byId('contact-cap').value = String(profile.cap);
  byId('platform').value = profile.platform;
  byId('credits').value = String(profile.credits);
  byId('company-only').checked = profile.companyOnly;
  plannerInputs.forEach((input, index) => { input.value = String(profile.planner[index]); });
  if (state.input && !state.input.sample) {
    state.input.mapping = { ...state.input.auto };
    state.input.edited.clear();
    applySavedMapping(state.input);
    buildMapping();
  }
  refreshPlatform();
  refreshBaseline();
  rerun();
}

function refreshProfiles() {
  const select = byId('profiles');
  select.replaceChildren(new Option('Unsaved workspace', ''), ...workspaceProfiles().map(({ id, name }) => new Option(name, id)));
  select.value = profileId;
}

function defaultProfile() {
  const { options, cap } = parseStored(DEFAULT_RULES_KEY, {});
  const planner = parseStored('cyberlead:pacing:v3', [1,25,3]);
  return readProfile({ version: 2, name: 'Unsaved workspace', options, cap, planner });
}

function persistRules() {
  const options = Object.fromEntries(RULE_CHECKBOXES.map(key => [key, byId(key).checked]));
  const cap = Number(byId('contact-cap').value);
  try {
    if (profileId) {
      const profiles = workspaceProfiles();
      const profile = profiles.find(entry => entry.id === profileId);
      if (!profile) throw new Error('Workspace unavailable');
      Object.assign(profile, { options, cap });
      saveLocal(PROFILE_KEY, JSON.stringify(profiles));
    } else {
      saveLocal(DEFAULT_RULES_KEY, JSON.stringify({ options, cap }));
    }
    status('preferences-status', 'Saved locally');
  } catch { status('preferences-status', 'Rules applied for this session only.', true); }
}

function draftKey(id = profileId) {
  return PRIVATE_FILTER_KEY + (id || 'default') + ':draft';
}

function draftMode(active, invalid = false) {
  state.pendingDraft = active;
  byId('draft-actions').hidden = !active;
  byId('upload-actions').hidden = active;
  if (invalid) byId('suppression-text').setAttribute('aria-invalid','true');
  else byId('suppression-text').removeAttribute('aria-invalid');
}

function showDraft(text, message, invalid = false) {
  draftMode(true, invalid);
  if (byId('suppression-text').value !== text) byId('suppression-text').value = text;
  status('list-save-status', message + ' Last valid list retained. Exports paused.',true);
}

function editSuppression(text, action = 'edit') {
  try {
    const previous = [...state.pastedStop,...state.importedStop];
    const incoming = Audit.blocklistEntries(text);
    const next = new Set(incoming);
    const removed = previous.filter(value => !next.has(value)).length;
    if (removed && action === 'edit') {
      saveLocal(draftKey(),text);
      showDraft(text,'This edit omits ' + removed + ' saved entries. Merge to keep them or replace to remove them.');
      return;
    }
    if (action === 'replace' && !confirm('Replace this client’s blocklist? ' + removed + ' existing entries will be removed.')) return;
    state.pastedStop = Audit.mergeBlocklist(previous,incoming,action === 'replace');
    state.importedStop = [];
    if (action !== 'edit') byId('suppression-text').value = state.pastedStop.join('\n');
    draftMode(false);
    persistSuppression();
  } catch (error) {
    let warning = storageError(error);
    try { saveLocal(draftKey(),text); }
    catch { warning += ' Could not save draft. Keep this tab open.'; }
    showDraft(text,warning,true);
  }
}

function finishEdit(action) {
  const field = byId('suppression-text');
  if (action === 'discard') {
    try {
      const saved = parseStored(PRIVATE_FILTER_KEY + (profileId || 'default'), []);
      state.pastedStop = Audit.blocklistEntries(saved.join('\n'));
      state.importedStop = [];
      localStorage.removeItem(draftKey());
      field.value = state.pastedStop.join('\n');
      draftMode(false);
      status('list-save-status','Previous list retained.');
    } catch (error) { showDraft(field.value,storageError(error)); }
  } else editSuppression(field.value,action);
  if (state.input) rerun();
  else renderWorkspaceState();
}
for (const action of ['merge','replace','discard']) byId(action + '-edit').onclick = () => finishEdit(action);

function persistSuppression() {
  const { emails, domains } = Audit.suppression([...state.pastedStop, ...state.importedStop]);
  try {
    // Store only validated tokens, never the source file or unrelated CSV columns.
    saveLocal(PRIVATE_FILTER_KEY + (profileId || 'default'), JSON.stringify([...emails, ...domains]));
    localStorage.removeItem(draftKey());
    const count = emails.size + domains.size;
    status('list-save-status', format(count) + (count === 1 ? ' unique entry' : ' unique entries') + ' saved locally.');
  } catch {
    showDraft(byId('suppression-text').value, 'Could not save this list. Free storage and retry.');
  }
}

function selectWorkspace(id) {
  const saved = parseStored(PRIVATE_FILTER_KEY + (id || 'default'), id ? null : []);
  if (!Array.isArray(saved) || saved.some(entry => typeof entry !== 'string')) throw new Error('Cannot read this workspace’s suppression list.');
  const entries = Audit.blocklistEntries(saved.join('\n'));
  const draft = localStorage.getItem(draftKey(id));
  if ((localStorage.getItem(ACTIVE_PROFILE_KEY) || '') !== id) saveLocal(ACTIVE_PROFILE_KEY, id);
  state.workspaceError = false;
  status('storage-warning', '');
  profileId = id;
  // Report branding, costing and live mailbox data belong to this session's
  // client. Never use another client's assumptions as the next profile's defaults.
  for (const key of ['warm-active','warm-pause','warm-last','warm-target','warm-bounce','shield-bounce',
    'sim-raw','sim-catch','roi-credit','roi-cost','agency-brand']) {
    const field = byId(key);
    field.value = field.defaultValue;
  }
  byId('agency-logo').value = '';
  agencyLogo = '';
  status('report-status', '');
  byId('dns-domain').value = '';
  byId('dns-results').replaceChildren();
  status('dns-status', '');
  status('pace-status', '');
  globalThis.lastSendingAudit = null;
  byId('dry-template').value = byId('snippet-subject').value = copyInput.value = '';
  changedCopy();
  stopJob++;
  state.pastedStop = entries;
  state.importedStop = [];
  state.loadingStop = state.stopError = false;
  byId('suppression-text').value = saved.join('\n');
  byId('clear-suppression').hidden = true;
  status('preferences-status', '');
  status('list-save-status', saved.length ? format(saved.length) + (saved.length === 1 ? ' saved entry' : ' saved entries') + ' loaded.' : '');
  draftMode(false);
  if (draft !== null) showDraft(draft,'Correct the unfinished blocklist edit.');
  status('suppression-status', '');
  status('status', '');
  clearLeadImport();
}

function saveProfile(profile, isImport = false) {
  const id = isImport ? makeWorkspaceId() : profileId || makeWorkspaceId();
  const profiles = workspaceProfiles().filter((entry) => entry.id !== id);
  if (profiles.length >= Shield.rules.maxProfiles) throw new Error('This browser already has 25 clients. Select a saved workspace to update it.');
  if (isImport) {
    saveLocal(PRIVATE_FILTER_KEY + id, '[]');
  } else {
    if (state.loadingStop || state.stopError || state.pendingDraft) throw new Error('Resolve the blocklist edit before saving a workspace.');
    const stop = Audit.suppression([...state.pastedStop, ...state.importedStop]);
    saveLocal(PRIVATE_FILTER_KEY + id, JSON.stringify([...stop.emails, ...stop.domains]));
  }
  saveLocal(PROFILE_KEY, JSON.stringify([...profiles, { ...profile, id }]));
  if (isImport) selectWorkspace(id);
  else {
    saveLocal(ACTIVE_PROFILE_KEY, id);
    profileId = id;
  }
  refreshProfiles();
  applyProfile(profile);
}

function baselineKey() {
  return BASELINE_KEY + (profileId || 'default');
}

function refreshBaseline() {
  compareJob++;
  byId('diff-results').replaceChildren();
  try {
    const baseline = parseStored(baselineKey(), null);
    byId('clear-snapshot').disabled = !baseline;
    status('snapshot-status', baseline ? format(baseline.approved.length) + ' approved leads · saved ' + new Date(baseline.date).toLocaleString('en-US') : 'No baseline saved for this workspace.');
  } catch (error) {
    status('snapshot-status', storageError(error), true);
  }
}

function storageError(error) {
  if (error.name === 'QuotaExceededError') return 'Browser storage is full. Clear an unused baseline or use a smaller file.';
  if (error.name === 'SecurityError') return 'Browser storage is unavailable. Open CyberLead from its website or local server.';
  return error.message;
}

async function compareFile(file) {
  const job = ++compareJob;
  const result = byId('diff-results');
  result.replaceChildren();
  try {
    const baseline = parseStored(baselineKey(), null);
    if (!baseline) throw new Error('Save an approved baseline before comparing a CSV.');
    const text = await file.text();
    if (job !== compareJob) return;
    const { headers, records } = leadTable(csvEngine.parse(text, { skipEmptyLines: 'greedy', preview: rowLimit() + 2 }), rowLimit());
    const auto = Audit.detect(headers);
    const input = { headers, mapping: { ...auto }, edited: new Set() };
    applySavedMapping(input);
    if (input.mapping.email < 0) throw new Error('The comparison CSV needs a recognized or saved Email column mapping.');
    const current = currentSuppression();
    const merged = { ...baseline, emails: [...baseline.emails, ...current.emails], domains: [...baseline.domains, ...current.domains] };
    const diff = LaunchQA.compare(merged, records, input.mapping);
    const issues = diff.filter((row) => row.issues.length);
    const summary = document.createElement('p');
    summary.textContent = format(issues.length) + ' rows with discrepancies · ' +
      format(diff.filter((row) => row.matched).length) + ' matched to the approved set · ' +
      format(diff.filter((row) => !row.matched && row.index != null).length) + ' unmatched · ' +
      format(diff.length - records.length) + ' missing from import.';
    const locationLabel = row => row.index == null ? 'Baseline entry ' + (row.position + 1) : 'CSV row ' + (row.index + 2);
    const list = document.createElement('ul');
    for (const row of issues.slice(0, 25)) {
      const item = document.createElement('li');
      item.textContent = locationLabel(row) + ' — ' + row.issues.join(', ');
      list.append(item);
    }
    result.append(summary, list);
    if (issues.length) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'button secondary';
      button.textContent = 'Download all discrepancies';
      button.addEventListener('click', () => {
        const checked = Audit.checkedCSV(csvEngine, { headers: ['Location', 'Discrepancies'],
          data: issues.map(row => [locationLabel(row), row.issues.join('; ')]) });
        downloadBlob(new Blob([checked.csv], { type: 'text/csv;charset=utf-8' }), 'cyberlead-import-diff.csv');
      });
      result.append(button);
    }
  } catch (error) {
    if (job === compareJob) result.textContent = storageError(error);
  }
}

function refreshPlatform() {
  updateExportButtons();
  renderPlanner();
  renderWorkspaceState();
}

function launchPack() {
  if (!proTools() || exportsPaused() || campaignHeld()) return;
  const platform = byId('platform').value;
  const provider = byId('provider-filter').value;
  const { csv, rows } = Audit.checkedCSV(csvEngine, guardedCampaign(platform, provider));
  const reasons = new Map();
  for (const row of state.rows) {
    for (const reason of row.reasons) {
      const label = row.status + ' · ' + reason;
      reasons.set(label, (reasons.get(label) ?? 0) + 1);
    }
  }
  const report = ['CyberLead AI · Client Launch Report', 'Platform: ' + PLATFORM_NAMES[platform],
    'Provider segment: ' + (provider || 'All'), 'Campaign CSV rows: ' + rows,
    statusLabel('Ready') + ': ' + (state.counts.Ready ?? 0), 'Manual Review: ' + (state.counts['Manual Review'] ?? 0),
    'Excluded: ' + (state.counts.Excluded ?? 0), '', 'Reason counts (a row may have multiple reasons)',
    ...[...reasons.entries()].sort().map(([reason, count]) => reason + ': ' + count)].join('\r\n');
  downloadBlob(LaunchQA.zip({ [platform + '-campaign-ready.csv']: csv, 'audit-report.txt': report }), 'cyberlead-launch-pack.zip');
  status('integrity', 'Launch Pack verified · ' + format(rows) + ' campaign rows and an aggregate audit report.');
}

async function checkBatchMX() {
  if (mxJob) return;
  if (state.input?.sample) {
    status('mx-status', 'Demo uses example MX records only. Load a real CSV to run live DNS checks.');
    return;
  }
  const domains = [...new Set(state.rows.filter(Shield.mxCandidate).map((row) => row.emailDomain))];
  if (!domains.length) return;
  const controller = new AbortController();
  mxJob = controller;
  updateExportButtons();
  renderWorkspaceState();
  const results = new Map();
  let next = 0;
  status('mx-status', 'Checking ' + format(domains.length) + ' unique email domains…');
  async function worker() {
    while (next < domains.length && !controller.signal.aborted) {
      const host = domains[next++];
      try {
        results.set(host, LaunchQA.mxResult(await LaunchQA.dns(host, 'MX', controller.signal)));
      } catch {
        if (controller.signal.aborted) return;
        results.set(host, { status: 'error' });
      }
      if (results.size % 10 === 0 && mxJob === controller) {
        status('mx-status', format(results.size) + ' of ' + format(domains.length) + ' unique email domains checked…');
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(6, domains.length) }, worker));
  if (mxJob !== controller) return;
  mxJob = null;
  if (controller.signal.aborted) status('mx-status', 'MX check cancelled.');
  else {
    mxApplied = true;
    for (const [host, result] of results) mxResults.set(host, result);
    status('mx-status', format(results.size) + ' domains checked · ' +
      format([...results.values()].filter((result) => result.status === 'error').length) + ' unverified.');
  }
  rerun();
}

async function checkSendingDomain() {
  const results = byId('dns-results');
  const host = Audit.domain(byId('dns-domain').value.trim());
  globalThis.lastSendingAudit = null;
  globalThis.refreshV25?.();
  results.replaceChildren();
  if (!host) {
    status('dns-status', 'Enter a valid sending domain, such as example.com.', true);
    return;
  }
  const button = byId('check-dns');
  const field = byId('dns-domain');
  button.disabled = field.disabled = true;
  status('dns-status', 'Checking records for ' + host + '…');
  let report;
  try {
    report = await Audit.auditDomain(host);
  } catch {
    status('dns-status','DNS verification failed. Check the domain and retry.',true);
    return;
  } finally { button.disabled = field.disabled = false; }
  if (Audit.domain(field.value.trim()) !== host) return;
  globalThis.lastSendingAudit = { host, ...report };
  const { mx, spf, dmarc } = report;
  globalThis.trackSendingDomain?.(host, report);
  const unavailable = 'Unknown · DNS lookup failed.';
  const descriptions = [
    mx.status === 'ok' ? 'Found · ' + mx.providers.join(', ') + ' · ' + mx.hosts.map(({ exchange }) => exchange).join(', ') :
      mx.status === 'unknown' ? unavailable : mx.nullMx ? 'Null MX · Domain does not accept email.' : 'Missing · No explicit MX record.',
    spf.status === 'unknown' ? unavailable : spf.status === 'missing' ? 'Missing · No SPF record.' :
      spf.multiple ? 'Review · Multiple SPF records.' : spf.issue ? 'Review · ' + spf.issue : spf.qualifier === '-' ? 'Found · -all specifies hard fail.' :
      spf.qualifier === '~' ? 'Found · ~all specifies soft fail.' : 'Review · No -all or ~all mechanism.',
    dmarc.status === 'unknown' ? unavailable : dmarc.status === 'missing' ? 'Missing · No direct DMARC record. A parent policy may apply.' :
      dmarc.multiple ? 'Review · Multiple DMARC records.' : !dmarc.policy ? 'Review · No recognized DMARC policy.' :
        (dmarc.strict && !dmarc.issue ? 'Pass · ' : 'Review · ') + 'p=' + dmarc.policy + (dmarc.strict && !dmarc.issue ? ' · enforced' : ' · full enforcement required') +
          (dmarc.issue ? ' · ' + dmarc.issue : ''),
  ];

  ['MX', 'SPF', 'DMARC'].forEach((name, index) => {
    const term = document.createElement('dt');
    term.textContent = name;
    const detail = document.createElement('dd');
    detail.textContent = descriptions[index];
    results.append(term, detail);
  });
  status('dns-status', 'DNS results for ' + host + '. Record presence alone does not establish delivery readiness.');
  globalThis.refreshV25?.();
}

function invalidateDryRun() {
  dryResults = null;
  byId('dry-output').hidden = byId('dry-detail').hidden = true;
  byId('dry-prev').disabled = byId('dry-next').disabled = true;
  byId('run-dry').disabled = exportsPaused() || !campaignRows().length;
  status('dry-status', '');
}

function renderDryRun() {
  const { rows, template, index } = dryResults;
  const row = rows[index];
  const result = LaunchQA.dryRun(template, row, state.input.headers, state.input.records[row.index]);
  const output = byId('dry-output');
  output.replaceChildren();
  let cursor = 0;
  for (const match of result.matches) {
    const mark = document.createElement('mark');
    mark.textContent = match[0];
    output.append(result.text.slice(cursor, match.index), mark);
    cursor = match.index + match[0].length;
  }
  output.append(result.text.slice(cursor));
  output.hidden = false;
  const detail = byId('dry-detail');
  detail.textContent = 'Example ' + (index + 1) + ' of ' + format(rows.length) + ' · CSV row ' + (row.index + 2) +
    ' · ' + result.words + ' words' + (result.words >= 90 ? ' (target: under 90)' : '') +
    (result.issues.length ? ' · ' + result.issues.join(', ') : '');
  detail.hidden = false;
  byId('dry-prev').disabled = index === 0;
  byId('dry-next').disabled = index + 1 >= rows.length;
}

async function runDry() {
  const template = byId('dry-template').value;
  if (!template.trim()) {
    status('dry-status', 'Enter an email template first.', true);
    return;
  }
  const rows = campaignRows();
  if (!rows.length || exportsPaused()) return;
  invalidateDryRun();
  byId('run-dry').disabled = true;
  const subject = byId('snippet-subject').value.trim();
  const run = { template, rows, index: 0, clean:false };
  dryResults = run;
  updateDiagnostics();
  let flagged = 0;
  let long = 0;
  let copy = 0;
  const { headers, records } = state.input;
  status('dry-status', 'Rendering ' + format(rows.length) + ' examples…');
  for (let index = 0; index < rows.length; index++) {
    if (index && index % 250 === 0) {
      await new Promise((resolve) => setTimeout(resolve, 0));
      if (dryResults !== run) return;
    }
    const row = rows[index];
    const result = LaunchQA.dryRun(template, row, headers, records[row.index]);
    const title = subject && LaunchQA.dryRun(subject, row, headers, records[row.index]);
    if (result.issues.length || !result.words || (title && (!title.words || title.issues.length))) flagged++;
    if (result.words >= 90 || title?.words >= 90) long++;
    if (result.score || title?.score) copy++;
  }
  run.clean = !flagged && !long && !copy;
  updateDiagnostics();
  status('dry-status', format(rows.length) + ' previews · ' + format(flagged) + ' with template or AI errors · ' +
    format(long) + ' at 90 words or more · ' + format(copy) + ' with copy risk.');
  byId('run-dry').disabled = false;
  renderDryRun();
}

byId('guided-next').addEventListener('click', () => { guidedIndex++; renderGuided(); });
byId('guided-undo').addEventListener('click', () => { fixes.pop()?.(); rerun(); });
for (const key of [...RULE_CHECKBOXES, 'contact-cap']) byId(key).addEventListener('change', persistRules);
for (const button of document.querySelectorAll('[data-scenario]')) button.addEventListener('click', () => loadIncident(button.dataset.scenario));
byId('run-again').addEventListener('click', () => fileInput.click());
byId('platform').addEventListener('change', refreshPlatform);
byId('provider-filter').addEventListener('change', refreshPlatform);
byId('verify-mx').addEventListener('click', checkBatchMX);
byId('cancel-mx').addEventListener('click', () => mxJob?.abort());
byId('dns-form').addEventListener('submit', (event) => { event.preventDefault(); checkSendingDomain(); });
byId('dry-template').addEventListener('input', invalidateDryRun);
byId('run-dry').addEventListener('click', runDry);
byId('dry-prev').addEventListener('click', () => { dryResults.index--; renderDryRun(); });
byId('dry-next').addEventListener('click', () => { dryResults.index++; renderDryRun(); });

byId('profiles').addEventListener('change', () => {
  const id = byId('profiles').value;
  try {
    const profile = workspaceProfiles().find((entry) => entry.id === id);
    const settings = profile ? readProfile(profile) : defaultProfile();
    selectWorkspace(profile ? id : '');
    applyProfile(settings);
    if (!profile) byId('profile-name').value = '';
    status('profile-status', profile ? 'Workspace loaded.' : 'Opened an unsaved workspace.');
  } catch (error) {
    byId('profiles').value = profileId;
    status('profile-status', storageError(error), true);
  }
});
byId('save-profile').addEventListener('click', () => {
  try { saveProfile(captureProfile()); status('profile-status', 'Workspace saved in this browser.'); }
  catch (error) { status('profile-status', storageError(error), true); }
});
byId('export-profile').addEventListener('click', () => {
  try {
    const profile = captureProfile();
    downloadBlob(new Blob([JSON.stringify(profile, null, 2)], { type: 'application/json' }), 'cyberlead-profile.json');
    status('profile-status', 'Profile exported with settings only.');
  } catch (error) { status('profile-status', storageError(error), true); }
});
byId('import-profile').addEventListener('change', async (event) => {
  const [file] = event.target.files;
  event.target.value = '';
  if (!file) return;
  try {
    if (file.size > 65536) throw new Error('Choose a profile JSON under 64 KB.');
    const profile = readProfile(JSON.parse(await file.text()));
    saveProfile(profile, true);
    status('profile-status', 'Imported as a new workspace.');
  } catch (error) { status('profile-status', storageError(error), true); }
});
byId('save-snapshot').addEventListener('click', () => {
  try {
    saveLocal(baselineKey(), JSON.stringify(LaunchQA.snapshot(state.rows, currentSuppression())));
    refreshBaseline();
  } catch (error) { status('snapshot-status', storageError(error), true); }
});
byId('clear-snapshot').addEventListener('click', () => {
  try { localStorage.removeItem(baselineKey()); refreshBaseline(); }
  catch (error) { status('snapshot-status', storageError(error), true); }
});
byId('compare-file').addEventListener('change', (event) => {
  const [file] = event.target.files;
  event.target.value = '';
  if (file) compareFile(file);
});
byId('review-sample').addEventListener('click', () => {
  try {
    if (exportsPaused() || !permittedExport('review')) return;
    const sample = LaunchQA.reviewSample(state.rows);
    const data = sample.map((row) => [String(row.index + 2), statusLabel(row.status),
      row.code === 'suppression' ? '' : row.data.company, row.code === 'suppression' ? '' : row.data.title, row.reasons.join('; ')]);
    const { csv } = Audit.checkedCSV(csvEngine, { headers: ['CSV Row', 'Status', 'Company', 'Job Title', 'Reason'], data });
    downloadBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), 'cyberlead-review-sample.csv');
    status('sample-status', format(sample.length) + ' rows sampled across the available audit segments. Email addresses omitted.');
  } catch (error) { status('sample-status', error.message, true); }
});
byId('launch-pack').addEventListener('click', () => {
  try { launchPack(); } catch (error) { status('integrity', error.message, true); }
});

try { refreshProfiles(); } catch (error) { status('profile-status', storageError(error), true); }
refreshBaseline();
renderWorkspaceState();
