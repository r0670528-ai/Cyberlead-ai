'use strict';

(() => {
  const { rules } = Shield;
  const ledgerKey = 'cyberlead:impact:v3';
  const dialog = byId('details-dialog');
  const percent = value => value == null ? '—' : value.toFixed(2) + '%';
  const money = n => n.toLocaleString('en-US', {style:'currency', currency:'USD'});
  const el = (tag, text) => {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  };
  function tiles(id, pairs) {
    byId(id).replaceChildren(...pairs.map(([label, value]) => {
      const tile = document.createElement('div');
      tile.append(el('strong', value), el('span', label));
      return tile;
    }));
  }
  function explain(title, paragraphs) {
    byId('dialog-heading').textContent = title;
    byId('dialog-body').replaceChildren(...paragraphs.map(text => el('p', text)));
    byId('dialog-log').hidden = title === 'Deliverability Changelog';
    if (!dialog.open) dialog.showModal();
  }
  function log() {
    explain('Deliverability Changelog', ['CyberLead rules ' + rules.revision + ' · Updated ' + rules.lastUpdated, ...rules.changes]);
  }
  byId('changelog-open').textContent = 'Ruleset: Updated ' + rules.lastUpdated;
  byId('changelog-open').onclick = byId('dialog-log').onclick = log;

  // One replaceable aggregate per input digest. No samples, CSV cells or sender
  // names in the ledger. Repeated mappings, price edits and reimports cannot add a second entry.
  function readLedger() {
    const value = parseStored(ledgerKey, { audits: {}, domains: {} });
    if (!value?.audits || !value.domains) throw Error('Invalid counter');
    return value;
  }
  let totals = [];
  function ledger(change) {
    try {
      const value = readLedger();
      if (change?.(value)) saveLocal(ledgerKey, JSON.stringify(value));
      const audits = Object.values(value.audits);
      const sum = key => audits.reduce((n, item) => n + item[key], value.archived?.[key] || 0);
      totals = [['Est. Clay credits saved', format(sum('credits'))], ['Estimated value', money(sum('dollars'))],
        ['Hard-bounce risks blocked', format(sum('hard'))], ['Sending domains protected', format(Object.keys(value.domains).length)]];
      tiles('lifetime', totals);
      byId('roi-open').textContent = 'Lifetime ROI · ' + money(sum('dollars')) + ' · Pre-Flight Estimate';
    } catch {
      status('storage-warning', 'Lifetime totals unavailable. Check storage access and available space.', true);
    }
  }
  async function digest(text) {
    const result = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(result), byte => byte.toString(16).padStart(2, '0')).join('');
  }
  globalThis.startAuditFingerprint = input => {
    input.fingerprint = digest(JSON.stringify([input.headers, input.records])).catch(() => {
      status('storage-warning', 'A secure browser context is needed for anonymous lifetime totals.', true);
      return null;
    });
  };
  globalThis.trackSendingDomain = async (host, report) => {
    if (report.verdict !== 'ok' || !report.dmarc.strict) return;
    try {
      const key = await digest(host);
      ledger(value => {
        if (value.domains[key]) return false;
        value.domains[key] = true;
        return true;
      });
    } catch { status('storage-warning', 'Could not count this sending domain locally.', true); }
  };
  window.addEventListener('storage', event => { if (event.key === ledgerKey) ledger(); });
  window.addEventListener('cyberlead:rotated', () => {
    ledger();
    status('storage-warning','Older audits were combined to free space. Reimporting an archived file may count it again.');
  });
  function showTotals() {
    explain('Lifetime ROI & Protection Counter', [
      ...totals.map(([key,n]) => key + ' · ' + n),
      'Pre-Flight Estimate · Repeating an audit replaces its previous estimate while its fingerprint is retained. Archived files can count again after storage rotation. Demos are excluded.',
      'Blocked risks count excluded malformed addresses, reported invalid mailboxes, dead domains and null MX. Actual bounces cannot be measured before sending.',
      'Protected domains count unique sender domains passing MX, SPF and strict DMARC. This measures checks completed, not changes to DNS.',
      'Only SHA-256 fingerprints and aggregate totals are saved by this counter. Clearing site data removes them.',
    ]);
  }
  byId('roi-open').onclick = document.querySelector('[data-lifetime]').onclick = showTotals;
  let math;
  const number = id => byId(id).valueAsNumber;
  const catchRate = () => byId('sim-catch').validity.valid ? number('sim-catch') : rules.riskPercent.catchAll;
  globalThis.renderThreat = () => {
    const {level,detail} = Shield.threatLevel(state.rows, globalThis.lastSendingAudit, observedBounce(), catchRate());
    const badge = byId('threat-level');
    badge.textContent = level || '—';
    badge.dataset.threat = level || '';
    const prefix = state.input?.sample ? 'Sample · ' : 'Pre-Flight Estimate · ';
    byId('threat-detail').textContent = level ? prefix + detail : 'Load a CSV or check sender DNS.';
    try {
      const key = 'cyberlead:threat:v32';
      if (level) sessionStorage.setItem(key, JSON.stringify({level, detail:'Last check · ' + prefix + detail}));
      else sessionStorage.removeItem(key);
    } catch { /* The workspace indicator is independent of session storage. */ }
  };
  function impact() {
    renderThreat();
    const perRow = number('credits'), price = number('roi-credit');
    const valid = [perRow, price].every(n => Number.isFinite(n) && n >= 0);
    math = Shield.impact(state.rows, perRow, price, catchRate());
    const {excluded, credits, dollars, hard, reduction, reputationDelta} = math;
    const creditLabel = Number.isFinite(credits) && credits >= 0 ? format(credits) + ' Clay credits saved' : 'Set credits per row';
    const delta = reputationDelta == null ? '—' : (reputationDelta > 0 ? '+' : '') + reputationDelta.toFixed(1);
    for (const badge of document.querySelectorAll('.impact')) {
      badge.lastElementChild.textContent = state.rows.length
        ? 'Pre-Flight Estimate · ' + percent(reduction) + ' bounce reduction · ' + creditLabel + ' · ' + delta + ' reputation pts'
        : 'No CSV · 0 credits · bounce and reputation estimates pending';
      badge.onclick = () => explain('Impact & Math · Pre-Flight Estimate', [
        format(excluded) + ' excluded × ' + (perRow >= 0 ? format(perRow) : '—') + ' credits/row · ' + creditLabel +
          ' · ' + (valid ? money(dollars) : 'Set a value per credit') + ' estimated avoidance.',
        'Modeled bounce risk ' + percent(state.rows.length ? math.before : null) + ' raw → ' + percent(math.ready ? math.after : null) +
          ' Ready. Relative reduction = (raw − Ready) ÷ raw. ' + hard + ' hard-bounce risks were excluded.',
        'Scenario weights in percent · ' + Object.entries({...rules.riskPercent, catchAll:catchRate()}).map(([key,n])=>key+' '+n).join(' · '),
        'Reputation = 100 − 4 × risk percentage. Inbox = 98 − 2 × risk percentage, minus 15 points at the 2% guard. Both are bounded to 0–100.',
        'These are editable scenario assumptions and local audit counts. Provider telemetry, mailbox validity and realized savings are unavailable.',
      ]);
    }
    const input = state.input;
    if (input?.fingerprint && valid && Number.isFinite(dollars) && !exportsPaused()) {
      input.fingerprint.then(key => {
        if (!key) return;
        ledger(value => {
          const old = value.audits[key];
          if (old && old.credits === credits && old.dollars === dollars && old.hard === hard) return false;
          value.audits[key] = {credits, dollars, hard, updatedAt:Date.now()};
          return true;
        });
      });
    }
  }
  for (const key of ['credits', 'roi-credit', 'sim-catch']) byId(key).addEventListener('input', impact);

  // The reviewer inspects one opener at a time even with very large files.
  const picker = byId('opener-select');
  let openers = [], cursor = 0;
  function viewOpener() {
    const row = openers[cursor];
    byId('opener-message').textContent = state.input?.mapping.opener < 0
      ? 'Map an opener column to check personalized copy.'
      : row ? 'CSV row ' + (row.index + 2) + ' · ' + (row.evidence.join(', ') || 'No evidence flags')
        : 'No non-excluded rows with an opener.';
    byId('undo-fix').disabled = !fixes.length;
    const report = row && SpamShield.analyzeCopy(row.data.opener);
    byId('inspect-opener').disabled = !row;
    byId('opener-score').textContent = row ? row.naturalness + '% naturalness · ' + row.spamRisk + '/10 spam' : 'No opener';
    byId('opener-detail').textContent = report ? report.words + ' words · ' +
      (report.signals.join(' · ') || 'No copy flags') + ' · ' + row.data.opener : '';
    byId('open-prev').disabled = !cursor;
    byId('open-next').disabled = cursor >= openers.length - 1;
    byId('neutral-fix').hidden = !row?.evidence?.length || !canEditField('opener');
    byId('neutral-fix').onclick = row ? () => repairRow(row,'opener') : null;
  }
  function selectOpener(index) {
    cursor = index;
    const start = Math.floor(index / 50) * 50;
    picker.replaceChildren(...openers.slice(start,start+50).map((row, i) =>
      new Option('Row ' + (row.index+2) + ' · ' + (start+i+1) + '/' + openers.length, start+i)));
    picker.value = String(index);
    picker.disabled = !openers.length;
    viewOpener();
  }
  picker.onchange = () => selectOpener(Number(picker.value));
  byId('open-prev').onclick = () => selectOpener(cursor - 1);
  byId('open-next').onclick = () => selectOpener(cursor + 1);
  byId('inspect-opener').onclick = () => {
    copyInput.value = openers[cursor].data.opener;
    changedCopy(openers[cursor].index);
    copyInput.focus();
  };
  function snippet() {
    byId('snippet-title').textContent = byId('snippet-subject').value.trim() || 'No subject';
    byId('snippet-body').textContent = copyReport?.plain.slice(0,180) || 'Your message preview appears here.';
    byId('plain-score').textContent = copyReport ? copyReport.naturalness + '% naturalness · ' +
      (copyReport.isPlain ? 'Plain text' : 'HTML detected') + ' · ' +
      (copyReport.words <= rules.maxWords ? 'Under 90 words' : 'Shorten to 89 words') : 'Paste copy to score it.';
  }
  globalThis.refreshSnippet = snippet;
  byId('snippet-subject').oninput = () => { invalidateDryRun(); resetSeeds(); updateDiagnostics(); snippet(); };

  function hygiene() {
    byId('schema-label').textContent = (state.input?.schema || '') + ' · schema hint';
    const count = test => format(state.rows.filter(test).length);
    byId('hygiene-stats').textContent = count(r => r.stale) + ' stale · ' +
      count(r => r.parked || r.dead || ['null','nxdomain'].includes(r.mx?.status)) + ' ghost signals · ' +
      count(r => r.raw.linkedin && !r.profile) + ' unsafe profile links removed · ' +
      format(math.quarantined) + ' quarantined';
    openers = state.rows.filter(r => r.status !== 'Excluded' && r.data.opener);
    byId('opener-count').textContent = format(openers.filter(r => r.evidence.length).length) + ' flagged';
    openers.sort((a,b) => Number(Boolean(b.evidence.length)) - Number(Boolean(a.evidence.length)));
    selectOpener(0);
  }
  function chart(key, label, model) {
    const svgNS = 'http://www.w3.org/2000/svg';
    const make = (name, attrs = {}) => {
      const n = document.createElementNS(svgNS, name);
      for (const [k,v] of Object.entries(attrs)) n.setAttribute(k, v);
      return n;
    };
    const fig = document.createElement('figure');
    const svg = make('svg', {viewBox:'0 0 360 152','aria-hidden':'true'});
    const x = i => 34 + i*51, y = value => 125 - value*1.1;
    function axis(text, left, top) {
      const node = make('text', {x:left, y:top});
      node.textContent = text;
      svg.append(node);
    }
    for (const level of [0,50,100]) {
      svg.append(make('path', {d:'M31 '+y(level)+'H348',stroke:'#30363d'}));
      axis(level, 2, y(level)+4);
    }
    for (let i=0;i<7;i++) axis('D'+(i+1),x(i)-7,145);
    for (const [group, color] of [['raw','#ff938b'],['clean','#62d591']]) {
      const points = model[group].days.filter(d=>d[key] !== null).map(d=>[x(d.day-1),y(d[key])]);
      if (!points.length) continue;
      svg.append(make('polyline',{points:points.map(p=>p.join(',')).join(' '),fill:'none',stroke:color,'stroke-width':2.5}));
      for (const [cx,cy] of points) svg.append(make('circle',{cx,cy,r:3.4,fill:color}));
    }
    fig.append(el('figcaption', label),svg);
    return fig;
  }
  function simulate() {
    const plan = campaignPlan();
    const [activeDays,pauseDays,lastDaily,target] = warmInputs.map(input=>input.valueAsNumber);
    const warm = SpamShield.warmupReadiness({activeDays,pauseDays,lastDaily,target,maxBounce:observedBounce() ?? 0});
    const note = byId('simulation-note'), results = byId('simulation-results');
    results.hidden = true;
    if (!state.input) return;
    if (!plan.capacity || !warm || !byId('sim-raw').validity.valid || !byId('sim-catch').validity.valid) {
      note.textContent = 'Check pacing, warmup and scenario inputs.'; return;
    }
    const cleanDaily = Math.min(plan.dailyLimit,warm.limit) * plan.mailboxes;
    const model = Shield.simulate(state.rows,campaignRows(),{rawDaily:number('sim-raw'),cleanDaily,catchRate:catchRate()});
    const {firstHold, catchDay} = model.raw;
    note.textContent = (firstHold ? 'Modeled raw throttle on day ' + firstHold + '. ' : 'Raw list stays below 2%. ') +
      (catchDay ? 'Catch-all risk changes the decision on day ' + catchDay + '. ' : 'No catch-all-driven crossing. ') +
      'Clean capacity ' + format(cleanDaily) + '/day.' + (!cleanDaily ? ' Warmup or bounce hold.' : '');
    byId('charts').replaceChildren(chart('inbox','Inbox placement (%)',model), chart('reputation','Domain reputation (0–100)',model));
    const lines = [];
    for(let i=0;i<7;i++) for (const group of ['raw','clean']) {
      const d = model[group].days[i];
      const tr = document.createElement('tr');
      const badge = d.inbox === null ? 'No sends' : d.hold ? 'Throttle' : 'Below 2%';
      const text = group === 'raw' && i+1 === catchDay ? 'Catch-all trigger' : badge;
      for (const item of [i+1, group === 'raw' ? 'Raw' : 'Clean',d.sends,percent(d.inbox === null ? null : d.rate),
        percent(d.inbox),d.reputation?.toFixed(1) ?? '—',text]) tr.append(el('td',item));
      tr.classList.toggle('at-risk', d.hold);
      lines.push(tr);
    }
    byId('sim-days').replaceChildren(...lines);
    results.hidden = false;
  }
  byId('simulate').onclick = () => {
    simulate();
    byId('simulation-note').scrollIntoView({block:'center'});
  };
  for (const field of [byId('sim-raw'), byId('sim-catch'), ...warmInputs]) field.addEventListener('input',simulate);

  function pacing() {
    const values = plannerInputs.map(input=>input.valueAsNumber);
    if (!plannerInputs.every(input=>input.validity.valid)) {
      status('pace-status','Enter valid whole numbers.',true);
    } else {
      try {
        if (profileId) {
          const profiles = workspaceProfiles();
          const item = profiles.find(row=>row.id === profileId);
          if (!item) throw Error();
          item.planner = values;
          saveLocal(PROFILE_KEY,JSON.stringify(profiles));
        } else saveLocal('cyberlead:pacing:v3',JSON.stringify(values));
        status('pace-status','Saved locally');
      } catch { status('pace-status','Session only. Browser storage unavailable.',true); }
    }
    renderPlanner();
    updateDiagnostics();
    simulate();
  }
  for(const field of plannerInputs) {
    const setting = byId('pace-' + field.id);
    field.addEventListener('input',()=>{ setting.value = field.value; pacing(); });
    setting.addEventListener('input',()=>{ field.value = setting.value; pacing(); });
  }
  function observe(source, target) {
    source.addEventListener('input',()=>{
      target.value = source.value;
      updateExportButtons();
      renderWorkspaceState();
    });
  }
  observe(byId('shield-bounce'),byId('warm-bounce'));
  observe(byId('warm-bounce'),byId('shield-bounce'));
  function routing() {
    const ready = state.rows.filter(r=>r.status === 'Ready');
    const counts = Shield.breakdown(ready);
    tiles('esp-breakdown', Object.entries(counts));
    const based = ready.filter(r=>r.mx?.imported).length;
    byId('esp-note').textContent = format(ready.length) + ' Ready · ' + format(based) +
      (state.input?.sample ? ' demo MX records.' : ' CSV-supplied MX records. Use live verification to refresh.');
    const held = campaignHeld();
    byId('pacing-hold').hidden = !held;
    byId('bounce-state').textContent = held ? 'Hold · ≥2%' : observedBounce() === null ? 'Unmeasured' : 'Below 2%';
    byId('bounce-state').classList.toggle('error',held);
    const platform = byId('platform').value;
    for (const button of document.querySelectorAll('[data-route]')) {
      const count = ready.filter(row=>Router.eligible(row,platform,button.dataset.route)).length;
      button.disabled = !proTools() || held || exportsPaused() || !count;
      button.textContent = (button.dataset.route.startsWith('Google') ? 'Google' : 'Microsoft') + '-only CSV · ' + count;
    }
    const linkedin = ['heyreach','expandi'].includes(platform);
    byId('route-note').textContent = (linkedin ? 'Only Ready leads with a personal LinkedIn URL' +
      (platform==='heyreach' ? ' and both names' : '') + ' qualify. ' : '') +
      'Provider buttons select their own segment. Verify MX for unchecked leads. Quarantine is for review only.';
    byId('local-json').disabled = !proTools() || held || exportsPaused() || !campaignRows().length;
  }
  for(const button of document.querySelectorAll('[data-route]')) {
    button.onclick = () => downloadSegment('instantly',button.dataset.route);
  }
  byId('local-json').onclick = () => {
    if (!proTools() || exportsPaused() || campaignHeld()) return;
    let headers, data;
    try {
      ({headers,data} = guardedCampaign(byId('platform').value, byId('provider-filter').value));
    } catch (error) { status('integrity', error.message, true); return; }
    const leads = data.map(fields=>Object.fromEntries(headers.map((key,i)=>[key,fields[i]])));
    if (leads.length) downloadBlob(new Blob([JSON.stringify({leads})],{type:'application/json'}),'cyberlead-ready.json');
  };

  let currentCard, cardRows, cardKey;
  function flightId() {
    const used = new Set();
    try { for(const id of parseStored('cyberlead:flights:v3',[])) used.add(id); } catch { /* session only */ }
    let id;
    do {
      id = 'CL-FP-' + Array.from(crypto.getRandomValues(new Uint8Array(4)),b=>(b%36).toString(36)).join('').toUpperCase();
    } while (used.has(id));
    used.add(id);
    try { saveLocal('cyberlead:flights:v3',JSON.stringify([...used].slice(-10000))); } catch { /* storage optional */ }
    return id;
  }
  function renderCard() {
    const platform = byId('platform').value;
    const hold = exportsPaused() || campaignHeld() || !pilotApproved;
    const key = [platform,byId('provider-filter').value,hold,profileId].join('|');
    if (cardRows === state.rows && cardKey === key) return;
    cardRows = state.rows;
    cardKey = key;
    byId('proof-preview').hidden = true;
    byId('proof-text').textContent = '';
    byId('pass-fallback').hidden = true;
    byId('pass-fallback').value = '';
    status('pass-status','');
    currentCard = state.input && state.rows.length ? Proof.flight({
      id:flightId(), date:new Date().toISOString().slice(0,16).replace('T',' '),
      total:state.rows.length, selected:campaignRows(), platform:PLATFORM_NAMES[platform],
      sample:state.input.sample, hold,
    }) : null;
    byId('proof-save').disabled = byId('proof-build').disabled = !currentCard?.canApprove;
    byId('flight-text').textContent = currentCard ? Proof.passLines(currentCard).join('\n') : '';
    byId('flight-text').classList.toggle('hold',hold);
    for (const id of ['pass-copy','pass-html','pass-png']) byId(id).disabled = !currentCard || exportsPaused();
  }
  globalThis.refreshFlight = renderCard;
  function saveDoc(proof) {
    if (!currentCard || exportsPaused() || (proof && !currentCard.canApprove)) return;
    const file = new Blob([Proof.cardHTML(currentCard,proof)],{type:'text/html;charset=utf-8'});
    downloadBlob(file,currentCard.id + (proof ? '-approval' : '-pass') + '.html');
  }
  byId('proof-build').onclick = () => {
    if (!currentCard?.canApprove) return;
    byId('proof-text').textContent = [...Proof.passLines(currentCard),'','Masked examples',...currentCard.examples].join('\n');
    byId('proof-preview').hidden = false;
  };
  byId('proof-save').onclick = () => saveDoc(true);
  byId('pass-html').onclick = () => saveDoc(false);
  byId('pass-copy').onclick = () => copyText(Proof.passLines(currentCard).join('\n'),'pass-status','pass-fallback');
  byId('pass-png').onclick = () => {
    const card = currentCard;
    const canvas = document.createElement('canvas');
    canvas.width = 1200;
    canvas.height = 820;
    const ctx = canvas.getContext('2d');
    if (!ctx) return status('pass-status','PNG unavailable. Download HTML instead.',true);
    Proof.drawPass(ctx,card);
    canvas.toBlob(file=>{
      if (currentCard !== card) return;
      if (file) downloadBlob(file,card.id + '-pass.png');
      else status('pass-status','Could not encode the PNG.',true);
    },'image/png');
  };
  globalThis.refreshPro = () => {
    plannerInputs.forEach(input=>{ byId('pace-'+input.id).value = input.value; });
    byId('profile-count').textContent = (byId('profiles').options.length - 1) + ' / ' + rules.maxProfiles;
    impact();
    hygiene();
    routing();
    simulate();
    renderCard();
  };
  ledger();
  snippet();
  refreshPro();
  if (new URLSearchParams(location.search).get('sample') === '1') loadSample(false);
})();
