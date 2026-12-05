'use strict';

const PROFILE_KEY = 'cyberlead:profiles:v2';
const BASELINE_KEY = 'cyberlead:baseline:v2:';
const PRIVATE_FILTER_KEY = 'cyberlead:blocklist:v2:';
const DEMO_HEADERS = [...SAMPLE_HEADERS, 'Opener', 'Source URL', 'Job Title', 'Contact ID'];
const DEMO_ROWS = [
  ['ava@apex.example', 'AVA', 'Chen', 'Apex Studio LLC', 'apex.example', '', 'Congrats on opening your London office.', '', 'Founder', 'demo-1'],
  ['leo@relay.example', 'Leo', 'Park', 'Relay Labs', 'relay.example', '', Audit.neutralOpener, '', 'Head of Growth', 'demo-2'],
  ['mei@harbor.example', 'Mei', 'Fox', 'Harbor Systems', 'harbor.example', '', '', '', 'CEO', 'demo-3'],
];
const DEMO_STOP = ['mei@harbor.example'];
const fixes = [];
let demoFixed = false;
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
  return state.rows.filter((row) => row.status === 'Ready' && (!provider || row.mx?.provider === provider));
}

function exportsPaused() {
  return Boolean(state.loadingStop || state.stopError || mxJob);
}

function resetWorkspaceImport() {
  mxJob?.abort();
  mxJob = null;
  mxResults.clear();
  mxApplied = false;
  excludedByUser.clear();
  fixes.length = 0;
  guidedIndex = 0;
  byId('provider-filter').value = '';
  status('mx-status', '');
}

function renderWorkspaceState() {
  invalidateDryRun();
  byId('launch-pack').disabled = exportsPaused() || !campaignRows().length;
  byId('review-sample').disabled = exportsPaused() || !state.rows.length;
  byId('save-snapshot').disabled = exportsPaused() || !state.counts?.Ready || state.input?.sample;
  byId('verify-mx').disabled = Boolean(mxJob) || state.loadingStop || state.stopError || !state.rows.some((row) =>
    row.emailDomain && (row.status === 'Ready' || row.code === 'mx-pending' ||
      (row.status === 'Manual Review' && row.mx?.status === 'error')));
  byId('cancel-mx').hidden = !mxJob;
  renderGuided();
}

function openDemo() {
  byId('interactive-demo').hidden = false;
  renderDemo();
  byId('interactive-demo').scrollIntoView({ block: 'start' });
  byId('demo-title').focus({ preventScroll: true });
}

function renderDemo() {
  const input = DEMO_ROWS.map((row) => [...row]);
  if (demoFixed) input[0][6] = Audit.neutralOpener;
  const rows = Audit.run(input, Audit.detect(DEMO_HEADERS), { normalize: true }, Audit.suppression(DEMO_STOP));
  byId('demo-rows').replaceChildren(...rows.map((row) => {
    const item = document.createElement('article');
    const label = document.createElement('strong');
    label.textContent = row.data.company;
    const badge = document.createElement('span');
    badge.className = 'status-badge ' + row.status.toLowerCase().replace(' ', '-');
    badge.textContent = statusLabel(row.status);
    const detail = document.createElement('p');
    detail.textContent = row.status === 'Excluded' ? 'This contact is on the suppression list.'
      : row.data.opener + (row.reasons.length ? ' — ' + row.reasons.join(', ') : '');
    item.append(label, badge, detail);
    if (row.index === 0 && !demoFixed) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'button secondary';
      button.textContent = 'Replace with a neutral opener';
      button.addEventListener('click', () => {
        demoFixed = true;
        renderDemo();
        byId('demo-reset').focus({ preventScroll: true });
      });
      item.append(button);
    }
    return item;
  }));
  const excluded = rows.filter((row) => row.status === 'Excluded').length;
  const held = rows.filter((row) => row.status !== 'Ready').length;
  const value = byId('credits').valueAsNumber;
  const credits = value >= 0 && Number.isFinite(value) ? value : 3;
  byId('demo-estimate').textContent = format(held) + (held === 1 ? ' row' : ' rows') + ' held back × ' + format(credits) + ' estimated credits per row = ' +
    format(held * credits) + ' credits deferred, including ' + format(excluded * credits) +
    ' for excluded rows. Manual Review rows may use credits after a fix.';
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
  parseLeadCSV(csvEngine.unparse([DEMO_HEADERS, ...rows]), names[scenario], { sample: true, suppression });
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
  const defaults = { normalize: true, 'clean-company': true };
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
      input.mapping[key] = -1;
      input.edited.add(key);
    } else if (entry) {
      const index = input.headers.flatMap((header, i) => Audit.keyOf(header) === Audit.keyOf(entry.header) ? [i] : [])[entry.occurrence];
      if (index !== undefined) {
        input.mapping[key] = index;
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

function selectWorkspace(id) {
  const saved = id ? parseStored(PRIVATE_FILTER_KEY + id, []) : [];
  profileId = id;
  stopJob++;
  state.pastedStop = saved;
  state.importedStop = [];
  state.loadingStop = state.stopError = false;
  byId('suppression-text').value = saved.join('\n');
  byId('clear-suppression').hidden = true;
  status('suppression-status', '');
  status('status', '');
  clearLeadImport();
}

function saveProfile(profile, isImport = false) {
  const id = isImport ? makeWorkspaceId() : profileId || makeWorkspaceId();
  const profiles = workspaceProfiles().filter((entry) => entry.id !== id);
  if (!isImport) {
    if (state.loadingStop || state.stopError) throw new Error('Resolve the blocklist upload before saving a workspace.');
    const stop = Audit.suppression([...state.pastedStop, ...state.importedStop]);
    localStorage.setItem(PRIVATE_FILTER_KEY + id, JSON.stringify([...stop.emails, ...stop.domains]));
  }
  localStorage.setItem(PROFILE_KEY, JSON.stringify([...profiles, { ...profile, id }]));
  if (isImport) selectWorkspace(id);
  else profileId = id;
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
    const { headers, records } = leadTable(csvEngine.parse(text, { skipEmptyLines: 'greedy', preview: MAX_ROWS + 2 }));
    const auto = Audit.detect(headers);
    const input = { headers, mapping: { ...auto }, edited: new Set() };
    applySavedMapping(input);
    if (input.mapping.email < 0) throw new Error('The comparison CSV needs a recognized or saved Email column mapping.');
    const diff = LaunchQA.compare(baseline, records, input.mapping);
    const issues = diff.filter((row) => row.issues.length);
    const summary = document.createElement('p');
    summary.textContent = format(issues.length) + ' rows with discrepancies · ' +
      format(diff.filter((row) => row.matched).length) + ' matched to the approved set · ' +
      format(diff.filter((row) => !row.matched).length) + ' unmatched.';
    const list = document.createElement('ul');
    for (const row of issues.slice(0, 25)) {
      const item = document.createElement('li');
      item.textContent = 'CSV row ' + (row.index + 2) + ': ' + row.issues.join(', ');
      list.append(item);
    }
    result.append(summary, list);
    if (issues.length) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'button secondary';
      button.textContent = 'Download all discrepancies';
      button.addEventListener('click', () => {
        const checked = Audit.checkedCSV(csvEngine, { headers: ['CSV Row', 'Discrepancies'],
          data: issues.map(({ index, issues }) => [String(index + 2), issues.join('; ')]) });
        downloadBlob(new Blob([checked.csv], { type: 'text/csv;charset=utf-8' }), 'cyberlead-import-diff.csv');
      });
      result.append(button);
    }
  } catch (error) {
    if (job === compareJob) result.textContent = storageError(error);
  }
}

function refreshPlatform() {
  const name = PLATFORM_NAMES[byId('platform').value];
  const provider = byId('provider-filter').value;
  document.querySelector('[data-export="instantly"]').textContent = 'Export for ' + name + (provider ? ' · ' + provider : ' (Campaign Ready CSV)');
  updateExportButtons();
  renderPlanner();
  renderWorkspaceState();
}

function launchPack() {
  const platform = byId('platform').value;
  const provider = byId('provider-filter').value;
  const { csv, rows } = Audit.checkedCSV(csvEngine, Audit.buildExport(state.rows, 'instantly', false, platform, provider));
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
  const domains = [...new Set(state.rows.filter((row) => row.emailDomain &&
     (row.status === 'Ready' || row.code === 'mx-pending' ||
       (row.status === 'Manual Review' && row.mx?.status === 'error'))).map((row) => row.emailDomain))];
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
  results.replaceChildren();
  if (!host) {
    status('dns-status', 'Enter a valid sending domain, such as example.com.', true);
    return;
  }
  const button = byId('check-dns');
  const field = byId('dns-domain');
  button.disabled = field.disabled = true;
  status('dns-status', 'Checking records for ' + host + '…');
  const lookups = await Promise.allSettled([LaunchQA.dns(host, 'MX'), LaunchQA.dns(host, 'TXT'), LaunchQA.dns('_dmarc.' + host, 'TXT')]);
  const descriptions = lookups.map((lookup, index) => {
    if (lookup.status === 'rejected') return 'Lookup failed · Try again when DNS is reachable.';
    if (index === 0) {
      const mx = LaunchQA.mxResult(lookup.value);
      if (mx.status === 'found') return 'Found · ' + mx.provider + ' · ' + mx.hosts.join(', ');
      return mx.status === 'null' ? 'Null MX · This domain does not accept incoming email.' : 'Missing · No explicit MX record found.';
    }
    const records = LaunchQA.txtRecords(lookup.value, index === 1 ? 'spf1' : 'DMARC1');
    if (!records.length) return index === 1 ? 'Missing · No SPF record found.' : 'Missing · No direct DMARC record found; a parent policy may apply.';
    if (records.length > 1) return 'Review · Multiple records found.';
    if (index === 1) {
      const all = records[0].match(/(?:^|\s)([-~+?]?)all(?:\s|$)/i)?.[1];
      return all === '-' ? 'Found · -all specifies hard fail.' : all === '~' ? 'Found · ~all specifies soft fail.' :
        'Review · No -all or ~all mechanism found in this record.';
    }
    const policy = records[0].match(/(?:^|;)\s*p\s*=\s*([a-z]+)\s*(?:;|$)/i)?.[1].toLowerCase();
    return ['quarantine', 'reject'].includes(policy) ? 'Found · p=' + policy + ' requests enforcement.' :
      policy === 'none' ? 'Found · p=none requests monitoring.' : 'Review · No recognized DMARC policy found.';
  });
  ['MX', 'SPF', 'DMARC'].forEach((name, index) => {
    const term = document.createElement('dt');
    term.textContent = name;
    const detail = document.createElement('dd');
    detail.textContent = descriptions[index];
    results.append(term, detail);
  });
  status('dns-status', 'DNS results for ' + host + '. Record presence alone does not establish delivery readiness.');
  button.disabled = field.disabled = false;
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
  const run = { template, rows, index: 0 };
  dryResults = run;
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
    if (result.issues.length) flagged++;
    if (result.words >= 90) long++;
    if (result.matches.length) copy++;
  }
  status('dry-status', format(rows.length) + ' previews · ' + format(flagged) + ' with template or AI errors · ' +
    format(long) + ' at 90 words or more · ' + format(copy) + ' with flagged phrases.');
  byId('run-dry').disabled = false;
  renderDryRun();
}

byId('demo-reset').addEventListener('click', () => { demoFixed = false; renderDemo(); });
byId('demo-load').addEventListener('click', () => loadSample(true));
byId('guided-next').addEventListener('click', () => { guidedIndex++; renderGuided(); });
byId('guided-undo').addEventListener('click', () => { fixes.pop()?.(); rerun(); });
for (const radio of document.querySelectorAll('[name="workspace-mode"]')) {
  radio.addEventListener('change', () => {
    byId('guided').hidden = radio.value !== 'guided';
    byId('agency').hidden = radio.value !== 'agency';
    renderGuided();
  });
}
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
    selectWorkspace(profile ? id : '');
    applyProfile(readProfile(profile ?? { version: 2, name: 'Unsaved workspace' }));
    if (!profile) byId('profile-name').value = '';
    status('profile-status', profile ? 'Workspace loaded.' : 'Opened an unsaved workspace.');
  } catch (error) { status('profile-status', storageError(error), true); }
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
    localStorage.setItem(baselineKey(), JSON.stringify(LaunchQA.snapshot(state.rows, currentSuppression())));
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
