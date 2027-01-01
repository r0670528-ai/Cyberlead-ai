import { detect, run, suppression, neutralOpener, estimateClay } from '../core/auditorEngine.js';

const demo = [
  ['riley@lattice.example', 'Riley', 'Lattice Studio', 'lattice.example', neutralOpener, ''],
  ['alex@relay.example', 'Alex', 'Relay Labs', 'relay.example', 'Congrats on opening an office in Berlin.', ''],
  ['jamie@harbor.example', 'Jamie', 'Harbor Group', 'harbor.example', neutralOpener, ''],
];
const demoMapping = detect(['Email', 'First Name', 'Company Name', 'Domain', 'Opener', 'Source URL']);
const blocked = suppression(['jamie@harbor.example']);
const byId = (id) => document.getElementById(id);
let repaired = false;

function showThreat() {
  const label = byId('threat-level');
  const detail = byId('threat-detail');
  try {
    const last = JSON.parse(sessionStorage.getItem('cyberlead:threat:v32'));
    if (['Low','Moderate','High','Critical'].includes(last?.level)) {
      label.textContent = label.dataset.threat = last.level;
      detail.textContent = last.detail;
      return;
    }
  } catch { /* No previous audit available in this tab. */ }
  label.textContent = '—';
  detail.textContent = 'Load a CSV or check sender DNS in the auditor.';
}
window.addEventListener('pageshow', showThreat);

function renderDemo(focusId) {
  const input = demo.map((row) => [...row]);
  if (repaired) input[1][4] = neutralOpener;
  const rows = run(input, demoMapping, { normalize: true }, blocked);
  byId('demo-rows').replaceChildren(...rows.map((row) => {
    const article = document.createElement('article');
    const badge = document.createElement('span');
    badge.className = 'status-badge ' + row.status.toLowerCase().replace(' ', '-');
    badge.textContent = row.status;
    const company = document.createElement('h3');
    company.textContent = row.data.company;
    const detail = document.createElement('p');
    detail.textContent = row.reasons.join('. ') || 'Passed pre-flight checks';
    article.append(badge, company, detail);
    if (row.index === 1 && !repaired) {
      const button = document.createElement('button');
      button.type = 'button';
      button.id = 'demo-fix';
      button.className = 'button secondary';
      button.textContent = 'Use a neutral opener';
      button.addEventListener('click', () => { repaired = true; renderDemo('demo-reset'); });
      article.append(button);
    }
    return article;
  }));
  const ready = rows.filter(({ status }) => status === 'Ready').length;
  const held = rows.length - ready;
  const estimate = estimateClay(rows.filter(({ status }) => status === 'Excluded').length, 3, 0.01, 0.02);
  byId('demo-estimate').textContent = 'Pre-Flight Estimate · ' + ready + ' of 3 Ready · ' + held * 3 +
    ' credits held from the first pass · ' + estimate.credits + ' estimated credits avoided on excluded rows.';
  byId('case-roi').textContent = 'Pre-Flight Estimate · ' + estimate.roi.toFixed(0) + '% modeled ROI in the sample · ' + estimate.credits +
    ' excluded-row credits at $0.01 per credit and a $0.02 audit cost. Project cards above show measured scope.';
  if (focusId) byId(focusId)?.focus({ preventScroll: true });
}

byId('demo-reset').addEventListener('click', () => {
  repaired = false;
  renderDemo('demo-fix');
});
renderDemo();

const plans = {
  starter: 'Starter · Free',
  pro: 'Pro Unlimited · $19/mo',
  leads: 'Done-For-You Verified Leads · $99',
  launch: 'Outbound Launch Setup · $249',
  pilot: 'Free audit + 50 verified ICP leads',
};
const order = byId('order');
const form = byId('order-form');
const address = 'info@cyberleadai.com';
const draftButton = form.querySelector('[type="submit"]');
let selectedPlan;
let copyRevision = 0;
const fallback = byId('order-copy');

function clearOrderCopy() {
  copyRevision++;
  fallback.hidden = true;
  fallback.value = '';
  byId('order-status').textContent = '';
}

form.addEventListener('input', clearOrderCopy);
form.addEventListener('reset', clearOrderCopy);

function body() {
  const fields = new FormData(form);
  const lines = [
    'Plan: ' + plans[selectedPlan],
    'Name: ' + fields.get('name').trim(),
    'Work Email: ' + fields.get('email').trim(),
    'Target ICP / Notes: ' + fields.get('notes').trim(),
  ];
  if (!byId('payment-choice').hidden) lines.push('Payment method: ' + fields.get('payment'));
  return lines.join('\n');
}

for (const button of document.querySelectorAll('[data-order]')) {
  button.addEventListener('click', () => {
    selectedPlan = button.dataset.order;
    form.reset();
    byId('order-title').textContent = plans[selectedPlan];
    const free = selectedPlan === 'pilot' || selectedPlan === 'starter';
    byId('payment-choice').hidden = free;
    order.querySelector('p:not(.eyebrow)').textContent = free
      ? 'Tell us about your target audience and what you want to audit.'
      : 'Choose a payment method. We’ll confirm your order and send payment instructions by email.';
    draftButton.textContent = free ? 'Open email request' : 'Request invoice by email';
    byId('order-plan').textContent = selectedPlan === 'pilot' ? 'Please include an industry, target role, and region.' : '';
    order.showModal();
  });
}
if (new URLSearchParams(location.search).get('plan') === 'pro') document.querySelector('[data-order=pro]').click();
byId('close-order').addEventListener('click', () => order.close());
form.addEventListener('submit', (event) => {
  event.preventDefault();
  location.href = 'mailto:' + address + '?subject=' + encodeURIComponent('CyberLead AI — ' + plans[selectedPlan]) +
    '&body=' + encodeURIComponent(body());
  byId('order-status').textContent = 'Send the draft from your email app. If it didn’t open, copy the request and email it to us.';
});
byId('copy-order').addEventListener('click', async () => {
  clearOrderCopy();
  const revision = copyRevision;
  const value = 'To: ' + address + '\n\n' + body();
  try {
    await navigator.clipboard.writeText(value);
    if (revision !== copyRevision || !order.open) return;
    byId('order-status').textContent = 'Email and request copied.';
  } catch {
    if (revision !== copyRevision || !order.open) return;
    fallback.value = value;
    fallback.hidden = false;
    fallback.select();
    byId('order-status').textContent = 'Select and copy the request.';
  }
});
