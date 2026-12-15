'use strict';

// Hashes keep the existing /auditor route and v2.5 deep links usable.
(() => {
  const links = [...document.querySelectorAll('[data-view]')];
  const panels = [...document.querySelectorAll('[data-panel]')];
  const sidebar = byId('sidebar');
  const menu = byId('open-nav');
  const mobile = matchMedia('(max-width: 860px)');
  const modeKey = 'cyberlead:mode:v3';

  function drawer(open, restoreFocus = false) {
    const active = mobile.matches && open;
    sidebar.classList.toggle('open', active);
    sidebar.inert = mobile.matches && !active;
    byId('scrim').hidden = !active;
    document.querySelector('.workspace-main').inert = active;
    document.body.classList.toggle('nav-open', active);
    menu.setAttribute('aria-expanded', String(active));
    if (active) sidebar.querySelector('[aria-current]').focus();
    else if (restoreFocus) menu.focus();
  }

  function navigate(focus = true) {
    const key = location.hash.slice(1);
    const panel = panels.find(item => item.dataset.panel === key) || panels[0];
    for (const item of panels) item.hidden = item !== panel;
    for (const link of links) {
      if (link.dataset.view === panel.dataset.panel) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    const heading = panel.querySelector('h1');
    document.title = heading.textContent + ' · CyberLead AI';
    drawer(false);
    if (focus) heading.focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  menu.addEventListener('click', () => drawer(true));
  document.querySelector('.skip').addEventListener('click', event => {
    event.preventDefault();
    byId('workspace').focus();
  });
  for (const id of ['close-nav', 'scrim']) byId(id).addEventListener('click', () => drawer(false, true));
  mobile.addEventListener('change', () => drawer(false));
  window.addEventListener('hashchange', () => navigate());
  for (const link of links) {
    link.addEventListener('click', () => {
      if (location.hash === link.hash) navigate();
    });
    link.addEventListener('keydown', event => {
      const index = links.indexOf(link);
      const next = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: links.length - 1 }[event.key];
      if (!Number.isInteger(next)) return;
      event.preventDefault();
      links[(next + links.length) % links.length].focus();
    });
  }
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && sidebar.classList.contains('open')) {
      drawer(false, true);
      return;
    }
    if (document.body.dataset.mode !== 'pro' || !event.altKey || event.ctrlKey || event.metaKey ||
        event.repeat || event.target.closest('input:not([type=radio]), select, textarea, [contenteditable]')) return;
    if (/^Digit[1-7]$/.test(event.code)) {
      event.preventDefault();
      links[Number(event.code.at(-1)) - 1].click();
    } else if (event.code === 'KeyO') {
      event.preventDefault();
      drawer(false);
      fileInput.click();
    }
  });

  function applyMode(mode) {
    const pro = mode === 'pro';
    document.body.dataset.mode = pro ? 'pro' : 'guided';
    for (const radio of document.querySelectorAll('[name="workspace-mode"]')) {
      radio.checked = radio.value === document.body.dataset.mode;
    }
    byId('guided').hidden = pro;
    setPanelDefaults();
    renderGuided();
    state.page = 0;
    if (state.input) renderPreview();
  }
  for (const radio of document.querySelectorAll('[name="workspace-mode"]')) {
    radio.addEventListener('change', () => {
      applyMode(radio.value);
      try { localStorage.setItem(modeKey, radio.value); }
      catch { status('storage-warning', 'Mode changes are available for this session only.', true); }
    });
  }

  function showOpener() {
    const issues = state.rows.filter(row => row.status === 'Manual Review' && row.evidence?.length);
    const first = issues[0];
    const button = byId('neutral-fix');
    byId('opener-count').textContent = format(issues.length) + ' flagged';
    byId('opener-message').textContent = state.input?.mapping.opener < 0
      ? 'Map an opener column to check personalized copy.'
      : first ? 'CSV row ' + (first.index + 2) + ' · ' + first.evidence.join(', ') + ' — ' + first.data.opener
        : 'No opener issues detected on the mapped, non-excluded rows.';
    button.hidden = !first || !canEditField('opener');
    button.onclick = button.hidden ? null : () => repairRow(first, 'opener');
    byId('undo-fix').disabled = !fixes.length;
  }
  byId('undo-fix').addEventListener('click', () => { fixes.pop()?.(); rerun(); });

  globalThis.refreshShell = () => {
    const loaded = Boolean(state.input);
    byId('suppression-warning').hidden = !(state.stopError || AgencySettings.loadError);
    document.body.classList.toggle('has-csv', loaded);
    for (const area of document.querySelectorAll('[data-empty]')) area.hidden = loaded;
    for (const area of document.querySelectorAll('[data-imported]')) area.hidden = !loaded;
    byId('row-total').textContent = loaded ? format(state.rows.length) + ' rows · ' +
      format(state.counts?.Ready ?? 0) + ' Ready' : 'No CSV loaded';
    byId('active-client').textContent = byId('profiles').selectedOptions[0]?.textContent || 'Unsaved workspace';
    showOpener();
  };

  navigate(false);
  try {
    applyMode(localStorage.getItem(modeKey));
    selectWorkspace('');
  } catch {
    state.stopError = true;
    byId('clear-suppression').hidden = false;
    status('suppression-status', 'Cannot read saved suppression. Replace or remove the list before exporting.', true);
  }
  try {
    applyProfile(defaultProfile());
    byId('profile-name').value = '';
  } catch {
    status('storage-warning', 'Could not restore saved rules. Review Settings & Suppression before exporting.', true);
  }
  refreshShell();
  if (new URLSearchParams(location.search).get('sample') === '1') loadSample(false);
})();
