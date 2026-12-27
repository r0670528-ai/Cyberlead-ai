import rules from './rules/complianceRules.json' with { type: 'json' };
import { mxResult } from './dns.js';
export { rules };

const risk = rules.riskPercent;
const roles = new Set(('info support sales admin contact hello office help team billing marketing careers hr jobs ' +
  'enquiries inquiries accounts service reception noreply donotreply webmaster postmaster abuse privacy security legal press operations').split(' '));

export function cleanText(value) {
  return value.replace(/(?:\p{Extended_Pictographic}|\p{Emoji_Modifier}|\p{Regional_Indicator}|\uFE0F|\u200D|[\u200B\uFEFF])/gu, '')
    .replace(/\s+/g, ' ').trim();
}

export function personalProfile(value) {
  if (!value || /\s/.test(value)) return '';
  try {
    const url = new URL(/^https?:\/\//i.test(value) ? value : 'https://' + value);
    if (!/(^|\.)linkedin\.com$/i.test(url.hostname) || url.username || url.password || url.port) return '';
    const match = url.pathname.match(/^\/(in|pub|sales\/people|sales\/lead)\/([^/]+)/i);
    if (!match) return '';
    const type = match[1].toLowerCase();
    const slug = decodeURIComponent(match[2]).split(',')[0];
    if (!slug || /[\\/\s?#{}]/.test(slug)) return '';
    const path = type === 'pub' ? url.pathname.replace(/\/+$/, '') : '/' + type + '/' + encodeURIComponent(slug);
    return 'https://www.linkedin.com' + path;
  } catch { return ''; }
}

export function importedMX(value) {
  if (!value) return null;
  if (/^(?:0\s+\.|null mx|nxdomain|no mx)$/i.test(value)) {
    return { status: /^nxdomain$/i.test(value) ? 'nxdomain' : /^no mx$/i.test(value) ? 'missing' : 'null', imported: true };
  }
  const hosts = value.trim().toLowerCase().split(/[,;\n]+/).map(x => x.trim().replace(/^\d+\s+/, ''));
  if (!hosts.every(host => /^(?:[a-z0-9-]+\.)+[a-z]{2,}\.?$/.test(host))) return null;
  return { ...mxResult({ status: 'ok', records: hosts.map(host => '10 ' + host) }), imported: true };
}

// Inspect every source column. Changing the visible mapping cannot erase a veto.
const normalize = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g, '');
const vendors = /(?:prospeo|apollo(?:io)?|zerobounce|neverbounce|hunter(?:io)?|snov(?:io)?|^zb)/g;
const negative = new Set(['invalid','undeliverable','hardbounce','hardbounced','bounced','mailboxnotfound',
  'donotmail','donotcontact','donotemail','dnc','spamtrap','abuse','disposable','unsubscribed','unsubscribe',
  'optout','optedout','suppressed','complained','blocked','blacklisted','invalidemail','spamcomplaint',
  'unsubscribedfromallemail','unsubscribedfromallemails','hasoptedoutofemail','hasoptedofemail','optedoutofemail',
  'rolebased','rolebasedemail','rolebasedaddress','rolemailbox','roleaccount']);
const uncertain = new Set(['risky','unknown','unverified','unverifiable','notverified','inconclusive','uncertain','pending']);
const positive = new Set(['valid','verified','deliverable','safe']);
const yes = new Set(['yes','y','true','1','on','x']);
const no = new Set(['no','n','false','0','off','none']);
const catchAllToken = token => /^(?:catch|accept)all(?:domain)?$/.test(token);
const consentVeto = /^(?:unsubscrib|optout|optedout|hasopted|donotmail|donotcontact|donotemail|dnc|suppressed)/;
const consentClear = new Set(['subscribed','optedin','optin','clear','clean','ok','allowed','contactable','notlisted']);
const subscriptionOK = new Set(['y','on','allowed','permitted','subscribed','optedin','optin','doubleoptin','singleoptin','active','confirmed','granted','given','yes','true','1']);
const subscriptionOff = new Set(['n','off','denied','refused','disallowed','notallowed','notpermitted','notsubscribed','neversubscribed','notoptedin','revoked','withdrawn','no','false','0']);
const withdrawn = new Set(['notsubscribed','neversubscribed','notoptedin','revoked','withdrawn']);
const words = { 'да': 'yes', 'нет': 'no' };
const flagToken = value => words[String(value ?? '').trim().toLowerCase()] ?? normalize(value);
const blank = value => !value || /^(?:[-–—]+|n\/?a|null)$/i.test(value);
const denied = value => /^(?:not|never|no)[\s_-]*(?:(?:on|in)[\s_-]*)?(?:the[\s_-]*)?(?:unsub(?:scribed?)?|opt(?:ed)?[\s_-]*out|suppressed|dnc|do[\s_-]*not[\s_-]*(?:contact|email|mail))(?:[\s_-]*list)?$/i.test(value);

// Tags and reply outcomes are free text. They can veto a contact, never verify
// or hold one, and ordinary labels stay neutral.
const labelColumn = /^(?:contact|person|lead|prospect|crm)*(?:tags?|labels?|lists?|listname)$|^(?:email|lead|contact|last|latest)*(?:reply|response)(?:status|type|category|label|outcome|result)$|^(?:contact|lead)?lifecyclestage$/;
const labelStop = new Set(['stop','remove','removeme','takemeoff']);
function labelVeto(value) {
  for (const raw of String(value ?? '').split(/[;,|/\r\n[\]"]+/)) {
    const part = raw.trim();
    if (!part || denied(part)) continue;
    const token = normalize(part);
    if (negative.has(token)) return token;
    const phrase = normalize(unsafePart.exec(part)?.[1]);
    if (consentVeto.test(phrase)) return phrase;
    if (labelStop.has(token) || /(?:^|[^a-z0-9])(?:dnc|unsub)(?=$|[^a-z0-9])/i.test(part) ||
        (/отписа|не\s+писать/i.test(part) && !/не\s+отписа/i.test(part))) return 'unsubscribed';
  }
  return '';
}

// CRM scope words around a consent field do not change its meaning.
const scope = /^(?:contact|person|lead|prospect|user|primary|work|business|email\d*|is|has|have|globally|global|marketing|sales|newsletter|gdpr)+/;
function consentKind(flag, header) {
  if (/отпис|не\s+(?:писать|беспокоить|контактировать|связываться)/i.test(header)) return 'out';
  const core = flag.replace(scope, '');
  // Links appear on every row, and phone or SMS preferences are not email consent.
  if (/(?:url|link|token|page|count|rate)s?$|sms|phone|call|whatsapp/.test(core)) return '';
  if (/^(?:unsubscrib|optedout|optout|donot(?:mail|email|contact))/.test(core)) return 'out';
  if (/^(?:dnc|unsub)(?:bed|status|flag|list|reason|date|time|at|on)?$/.test(core)) return 'out';
  if (/^(?:can|may|allow|okto)(?:be)?(?:email|mail|contact)(?:ed)?$/.test(core) ||
      (/^(?:permission|allowed)(?:status)?$/.test(core) && /email|marketing|newsletter|contact|gdpr/i.test(header))) return 'in';
  if (/^(?:subscribed|subscriptionstatus|opt(?:ed)?in|consent(?:ed|given)?)(?:status)?$/.test(core)) return 'in';
  return '';
}

// Unrecognized text in a catch-all column is not evidence of a normal domain.
function catchAllVerdict(value) {
  const text = String(value ?? '').trim();
  const token = flagToken(text);
  if (blank(text) || no.has(token) || positive.has(token) ||
      /^(?:(?:no|not|non)(?:a)?(?:catch|accept)all(?:domain)?|notdetected|undetected)$/.test(token)) return '';
  if (yes.has(token) || catchAllToken(token) || reportsCatchAll(text) ||
      /^(?:yes|true|likely|probabl[ey]|possibl[ey]|detected|confirmed)/.test(token)) return 'yes';
  return 'review';
}

// A provider may append a qualifier to "valid". Only match a complete label.
function reportsCatchAll(value) {
  if (!value) return false;
  const text = String(value).normalize('NFKC').toLowerCase();
  if (!text.includes('catch') && !text.includes('accept')) return false;
  const labels = text.replace(/\b(?:no|not|non)[\s_.-]*(?:catch|accept)[\s_.-]*all\b|(?:catch|accept)[\s_.-]*all\s*[:=]\s*(?:false|no|0)\b/g,'');
  return /(?:^|[^a-z0-9])(?:catch|accept)[\s_.-]*all(?:[\s_-]*domain)?(?=$|[^a-z0-9])/.test(labels);
}

// Numbered evidence belongs to a mailbox, never to the entire row.
function mailboxSlot(key) {
  if (/^(secondary|alternate|alternative|other|second)email|^email(?:status)?secondary/.test(key)) return 2;
  return Number(key.match(/email(?:address)?(\d+)/)?.[1] ?? key.match(/(\d+)$/)?.[1] ?? 1);
}

export function safetyColumns(headers) {
  const result = { statuses: [], flags: [], consentFlags: [], subscriptions: [], catchAll: [], mailboxCatchAll: new Set(), review: [], complaints: [],
    leadStatuses: [], labels: [], slots: [], addresses: [], generic: [] };
  headers.forEach((header, i) => {
    const full = normalize(header);
    const source = full.replace(vendors, '');
    result.slots[i] = mailboxSlot(source);
    const key = source.replace(/\d+$/, '').replace(/^(?:secondary|alternate|alternative|other|second)(?=email)/,'')
      .replace(/email(?:address|secondary)/,'email').replace(/^emailstatussecondary$/,'emailstatus');
    const flag = key.replace(/^(?:contact|email\d*|person|is)+/, '');
    if (key === 'leadstatus') result.leadStatuses.push(i);
    if (key === 'status' && full === key) result.generic.push(i);
    if (labelColumn.test(key)) { result.labels.push(i); return; }
    if (['spamtrap','abuse','spamcomplaint','complained'].includes(flag)) result.complaints.push(i);
    const consent = consentKind(flag, header);
    const knownCatchAll = catchAllToken(flag.replace(/^domain(?:is)?/,'').replace(/(?:email|mailbox|address)$/,'')) || flag === 'allaccepting';
    if (consent === 'in') result.subscriptions.push(i);
    else if (consent === 'out' || /^unsubscribed?reason$/.test(flag) || /^(?:unsubscribed?|optedout|optout)(?:at|date)$/.test(flag) ||
      (negative.has(flag) && consentVeto.test(flag))) result.consentFlags.push(i);
    else if (negative.has(key) || negative.has(flag)) result.flags.push(i);
    else if (knownCatchAll || /^(?:primary|work|business|email\d*|domain|mx|smtp|server|is|has)*(?:catch|accepts?)all(?:domain|email|mailbox|address)?(?:status|result|check|flag|detected)?$/.test(flag)) {
      result.catchAll.push(i);
      if (!knownCatchAll && source.includes('email')) result.mailboxCatchAll.add(i);
    }
    // Free-form CRM stages can veto a contact but never verify or hold one.
    else if (/^(?:contact|person|lead|prospect|email)*(?:marketing|campaign|outreach|contact|person|prospect)status$|^(?:contact|person|lead|prospect)?stage$/.test(key)) {
      result.leadStatuses.push(i);
      result.review.push(i);
    }
    else if (['reviewreason','cyberleadreview','cyberleadstatus','mailboxtype','quarantinereason','leadstatus'].includes(key)) result.review.push(i);
    else if (['emailtype','emailverificationstate','emailvalidatorstatus','emailverifierstatus','emailvalidationresult','emaildeliverabilityresult'].includes(key)) result.statuses.push(i);
    else if (/^(?:(?:work|business|primary|person|contact|personal)?email\d*)?(?:status|substatus|result|validity|verification|validation|deliverability|verificationstatus|validationstatus|verificationresult|validationresult|deliverabilitystatus)$/.test(key) ||
      (full !== key && key === '')) result.statuses.push(i);
  });
  return result;
}

// Expansions such as "do_not_mail - role_based" must retain the veto.
const unsafePart = /(?:^|[^a-z0-9])(invalid|undeliverable|hard[\s_-]*bounce[d]?|do[\s_-]*not[\s_-]*(?:mail|contact|email)|spam[\s_-]*trap|abuse|disposable|unsubscribe[d]?|opt(?:ed)?[\s_-]*out|role[\s_-]*based|blocked|suppressed)(?=$|[^a-z0-9])/i;

export function verificationSignals(cells, columns, mapped, strict = false, mapping) {
  const selected = columns?.slots?.[mapping?.email] ?? 1;
  const indices = columns?.statuses ?? [];
  const override = mapping?.verification;
  const extra = mapped && !indices.includes(override) && !columns?.subscriptions?.includes(override) &&
    !columns?.consentFlags?.includes(override) && !columns?.domainStatus?.has(override);
  let blocked = '', verified = false, catchAll = false, review = '', optedOut = false;
  let otherVerified = false;
  let complaint = (columns?.complaints ?? []).some(i => {
    const token = normalize(cells[i]);
    return token && !no.has(token);
  });
  for (let k=0; k<indices.length + (extra ? 1 : 0); k++) {
    const index = indices[k] ?? override;
    const value = k < indices.length ? cells[index] : mapped;
    if (reportsCatchAll(value)) catchAll = true;
    for (const part of String(value ?? '').split(/[;,|/:()[\]]+/)) {
      const token = normalize(part);
      if (!token) continue;
      const veto = negative.has(token) ? token : normalize(unsafePart.exec(part)?.[1]);
      if (['spamtrap','abuse','spamcomplaint'].includes(veto)) complaint = true;
      if (veto) {
        blocked = veto;
        if (consentVeto.test(veto)) optedOut = true;
      }
      else if (catchAllToken(token) && part === value) catchAll = true;
      else if (positive.has(token)) {
        const ambiguous = columns?.leadStatuses?.includes(index) || (columns?.generic?.includes(index) && indices.length > 1);
        const other = mapping && columns?.addresses?.some(i => i !== mapping?.email &&
          columns.slots[i] === selected && cells[i]?.trim() && cells[i].trim().toLowerCase() !== cells[mapping.email]?.trim().toLowerCase());
        if (ambiguous || other || (columns?.slots?.[index] ?? 1) !== selected) otherVerified = true;
        else verified = true;
      }
      else if (uncertain.has(token) || token === 'manualreview') review = 'Risky or unconfirmed email status';
      else if (token === 'excluded') blocked = 'suppression';
    }
  }
  // Consent is a separate signal. A subscription cannot verify a mailbox.
  for (const i of columns?.consentFlags ?? []) {
    const text = String(cells[i] ?? '').trim();
    const token = flagToken(text);
    if (blank(text) || no.has(token) || denied(text) || consentClear.has(token)) continue;
    // Reason text can be in any language, even when its ASCII token is empty.
    if (['active','pending','unknown'].includes(token)) review = 'Unconfirmed email subscription status';
    else optedOut = true;
  }
  for (const i of columns?.subscriptions ?? []) {
    const value = cells[i] ?? '';
    const token = flagToken(value);
    if (blank(value.trim()) || subscriptionOK.has(token) || denied(value.trim())) continue;
    if (negative.has(token) || subscriptionOff.has(token) || unsafePart.test(value)) optedOut = true;
    else review = 'Unconfirmed email subscription status';
  }
  for (const i of columns?.flags ?? []) {
    const token = normalize(cells[i]);
    if (token && !no.has(token)) blocked = 'suppression';
  }
  for (const i of columns?.labels ?? []) {
    const veto = labelVeto(cells[i]);
    if (!veto) continue;
    blocked = veto;
    if (consentVeto.test(veto)) optedOut = true;
    if (['spamtrap','abuse','spamcomplaint','complained'].includes(veto)) complaint = true;
  }
  function readCatchAll(value) {
    const verdict = catchAllVerdict(value);
    if (verdict === 'yes') catchAll = true;
    else if (verdict) review = 'Unconfirmed catch-all status';
  }
  for (const i of columns?.catchAll ?? []) {
    if (columns.mailboxCatchAll?.has(i) && columns.slots[i] !== selected) continue;
    readCatchAll(cells[i]);
  }
  if (mapping?.catchAll >= 0 && !columns?.catchAll?.includes(mapping.catchAll)) readCatchAll(cells[mapping.catchAll]);
  for (const i of columns?.domainStatus ?? []) {
    if (reportsCatchAll(cells[i])) catchAll = true;
  }
  for (const i of columns?.review ?? []) {
    const text = String(cells[i] ?? '').trim();
    if (!text || denied(text) || /^(?:ready|safe|valid|normal|personal|false|no|0)$/i.test(text)) continue;
    if (reportsCatchAll(text)) catchAll = true;
    const token = normalize(text);
    const veto = negative.has(token) ? token : normalize(unsafePart.exec(text)?.[1]);
    if (consentVeto.test(veto) || withdrawn.has(token)) optedOut = true;
    if (['spamtrap','abuse','spamcomplaint'].includes(veto)) complaint = true;
    if (veto || token === 'excluded') blocked = 'suppression';
    else if (columns?.leadStatuses?.includes(i)) continue;
    else review = 'Unresolved review or quarantine on reimport';
  }
  if (optedOut && !blocked) blocked = 'unsubscribed';
  if (!verified && otherVerified && !review) review = 'Verification does not identify the selected email';
  if (strict && !verified && !review && !catchAll) review = 'Missing or unrecognized verification status';
  return { blocked, verified, catchAll, review, complaint, optedOut };
}

// Reject impossible calendar dates even when Date.parse rolls into the next month.
function verificationAge(value, now) {
  const text = value?.trim();
  if (!text) return 'absent';
  const stamp = Date.parse(text);
  if (!Number.isFinite(stamp)) return 'invalid';
  const iso = /^(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?=$|[T\s])/i.exec(text);
  const us = !iso && /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?=$|\s)/.exec(text);
  if (!iso && !us) return 'invalid';
  const [,year,month,day] = iso || ['',us[3],us[1],us[2]];
  if (+month < 1 || +month > 12 || +day < 1 || +day > new Date(Date.UTC(+year,+month,0)).getUTCDate()) return 'invalid';
  // One day of tolerance covers local dates ahead of UTC.
  if (stamp - now > 86400000) return 'invalid';
  return now - stamp > rules.staleDays * 86400000 ? 'stale' : 'current';
}

export function assessContact(raw, email, mx, now, signals = verificationSignals([], null, raw.verification), cells, mapping) {
  const role = roles.has(email.split('@')[0].split('+')[0].replace(/[._-]/g, ''));
  const catchAll = signals.catchAll || catchAllVerdict(raw.catchAll) === 'yes' || reportsCatchAll(raw.domainStatus);
  const age = verificationAge(raw.verifiedAt, now);
  let stale = age === 'stale', invalidDate = age === 'invalid';
  for (const i of mapping?.safety?.verifiedAt ?? []) {
    if (i === mapping.verifiedAt) continue;
    const other = verificationAge(cells[i], now);
    if (other === 'stale') stale = true;
    if (other === 'invalid') invalidDate = true;
  }
  const verified = signals.verified && !signals.blocked && !signals.review && !catchAll && !invalidDate && !stale;
  const knownBad = Boolean(signals.blocked);
  const domainSignal = [raw.domainStatus, raw.verification].join(' ');
  const parked = /\b(?:parked|domain for sale|parking page)\b/i.test(domainSignal) && !/\bnot parked\b/i.test(domainSignal);
  const dead = /\b(?:nxdomain|dead|expired domain|domain expired|null mx|domain not found|nonexistent)\b/i.test(domainSignal) ||
    /^(?:expired|inactive|offline permanently|closed)$/i.test(raw.domainStatus);
  const catchScore = catchAll ? Math.min(100, 50 + 20 * Number(role) + 15 * Number(stale) +
    15 * Number(mx?.status !== 'found') + 10 * Number(!raw.linkedin)) : null;
  return { role, catchAll, catchScore, quarantine: role || catchAll, verified, knownBad, parked, dead, stale, invalidDate };
}

export function flightScore(selected, total) {
  if (!total || !selected) return 0;
  return selected === total ? 100 : Math.min(99, Math.round(100 * selected / total));
}

// A blocked domain covers its subdomains, never its parent or a lookalike.
export function suppressedHost(host, domains) {
  for (let name = host ?? ''; name.includes('.'); name = name.slice(name.indexOf('.') + 1)) {
    if (domains.has(name)) return true;
  }
  return false;
}

export function matchesSuppression(row, stop) {
  return stop.emails.has(row.data.email) ||
    [row.emailDomain, row.websiteDomain, row.sourceWebsite, ...(row.sourceDomains ?? []), ...(row.alternateDomains ?? [])]
      .some(host => suppressedHost(host, stop.domains)) ||
    Boolean(row.alternateEmails?.some(email => stop.emails.has(email)));
}

// Manual Review and domain-only Clay rows also need a last check against
// opt-outs. A different export type must never undo a source veto.
export function blockedForExport(row, stop) {
  if (row.consentBlocked || row.knownBad || row.signals?.blocked || row.code === 'suppression' || row.code === 'duplicate') return true;
  return Boolean(stop && matchesSuppression(row, stop));
}

// Recheck the original safety decision, fresh verification fields and active
// suppression lists at the platform boundary. A changed status alone never clears a hold.
export function preExportGuard(row, stop) {
  if (row.previousCatchAll && (!row.catchAllConfirmed || !row.verified)) return false;
  if (row.status !== 'Ready' || row.code || row.reasons?.length || row.quarantine ||
      row.knownBad || row.hardFailure || row.dead || row.parked || row.stale || row.invalidDate || row.role ||
      row.catchAll || row.signals?.blocked || row.signals?.review || !row.emailDomain ||
      !row.raw || row.raw.email.toLowerCase() !== row.data.email ||
      (row.mx && row.mx.status !== 'found') || (row.requireMX && !row.mx)) return false;
  for (const value of [row.raw.verification, row.data.verification]) {
    const current = verificationSignals([], null, value);
    if (current.blocked || current.review || current.catchAll) return false;
  }
  if (row.strictVerification && !row.verified) return false;
  if (row.raw.catchAll !== row.data.catchAll || catchAllVerdict(row.raw.catchAll)) return false;
  return !blockedForExport(row, stop);
}

export function validFallback(value) {
  return Boolean(value?.trim()) && !/^(?:n\/?a|unknown|none|null|undefined|[-–—]+)$/i.test(value.trim()) &&
    !/[{}<>]/.test(value);
}

export function renderVariables(template, lookup) {
  return template.replace(/\{\{\s*([\p{L}\p{N}_. -]+?)(?:\s*\|\s*([^{}|]*))?\s*\}\}/gu, (token, key, fallback) => {
    if (fallback !== undefined && !validFallback(fallback)) return token;
    const value = lookup(key.trim());
    return validFallback(value) ? value.trim() : fallback?.trim() || token;
  });
}

// All risk weights are scenario assumptions, never an SMTP result.
export function bounceWeight(row, catchRate = risk.catchAll) {
  if (row.hardFailure) return risk.dead;
  if (row.code === 'guard' || row.parked) return risk.typo;
  if (row.catchAll) return catchRate;
  if (row.role) return risk.role;
  if (row.stale) return risk.stale;
  return row.verified ? risk.verified : risk.unchecked;
}
export function breakdown(rows) {
  const groups = Object.fromEntries(rules.providerNames.map(name => [name, 0]));
  for (const row of rows) {
    const provider = row.mx?.provider;
    groups[Object.hasOwn(groups, provider) ? provider : 'Unchecked']++;
  }
  return groups;
}
const mean = (sum, n) => n ? sum / n : 0;
const bounded = value => Math.max(0, Math.min(100, value));
const reputation = rate => bounded(100 - rate * 4);
export function impact(rows, perRow, unit, catchRate = risk.catchAll) {
  let raw = 0, clean = 0, ready = 0, hard = 0, excluded = 0, quarantined = 0;
  for (const row of rows) {
    const weight = bounceWeight(row, catchRate);
    raw += weight;
    if (row.status === 'Ready') { ready++; clean += weight; }
    if (row.status === 'Excluded') {
      excluded++;
      if (row.hardFailure) hard++;
    }
    if (row.status === 'Manual Review' && row.quarantine) quarantined++;
  }
  const before = mean(raw, rows.length), after = mean(clean, ready);
  const credits = excluded * perRow;
  return {
    hard, excluded, ready, quarantined, before, after, credits, dollars: credits * unit,
    reduction: before && ready ? (before - after) / before * 100 : null,
    reputationDelta: ready ? reputation(after) - reputation(before) : null,
  };
}

export function bounceHold(observed) {
  return observed !== null && (!Number.isFinite(observed) || observed < 0 || observed >= rules.bounceLimit);
}

// Local, pre-send heuristic. Unknown DNS is not evidence of a missing record.
export function threatLevel(rows, dns, observed, catchRate = risk.catchAll) {
  let flagged = 0, weight = 0;
  for (const row of rows) {
    if (row.signals?.complaint || ['spamtrap','abuse','spamcomplaint'].includes(row.signals?.blocked)) flagged++;
    weight += bounceWeight(row, catchRate);
  }
  const share = mean(100 * flagged, rows.length);
  const modeled = mean(weight, rows.length);
  const measured = Number.isFinite(observed) && observed >= 0 && observed <= 100 ? observed : null;
  const rate = Math.max(modeled, measured ?? 0);
  const missing = ['spf','dmarc'].filter(key => dns?.[key]?.status === 'missing');
  const known = rows.length || measured !== null || ['spf','dmarc'].some(key =>
    ['ok','missing','warning'].includes(dns?.[key]?.status));
  const severity = Math.max(rate >= 5 ? 3 : rate >= rules.bounceLimit ? 2 : rate >= 1 ? 1 : 0,
    share >= 1 ? 3 : share >= 0.1 ? 2 : flagged ? 1 : 0);
  const level = known ? ['Low','Moderate','High','Critical'][Math.min(3, severity + missing.length)] : null;
  const details = [];
  if (rows.length) details.push('Spamtrap / abuse ' + flagged + '/' + rows.length, 'Raw bounce estimate ' + modeled.toFixed(2) + '%');
  if (measured !== null) details.push('Observed ' + measured + '%');
  for (const key of ['spf','dmarc']) details.push(key.toUpperCase() + ' ' + (dns?.[key]?.status || 'unchecked'));
  return { level, flagged, share, modeled, measured, missing, detail: details.join(' · ') };
}

// First touches only. A cumulative rate avoids resetting the risk at midnight.
// The counterfactual isolates the day catch-alls change the threshold decision.
export function simulate(rows, cleaned, {rawDaily, cleanDaily, catchRate = risk.catchAll}) {
  if (!Number.isSafeInteger(rawDaily) || rawDaily <= 0 || !Number.isSafeInteger(cleanDaily) || cleanDaily < 0 ||
      !Number.isFinite(catchRate) || catchRate < 0 || catchRate > 100) throw Error('Check the simulation inputs.');
  function project(list, capacity) {
    let count = 0, total = 0, withoutCatch = 0, firstHold = null, catchDay = null;
    const days = Array.from({ length: 7 }, (_, i) => {
      const start = count;
      for (const row of list.slice(start, start + capacity)) {
        const weight = bounceWeight(row, catchRate);
        total += weight;
        withoutCatch += row.catchAll ? risk.unchecked : weight;
        count++;
      }
      const rate = mean(total, count);
      const hold = rate >= rules.bounceLimit;
      if (hold && !firstHold) firstHold = i + 1;
      if (hold && !catchDay && mean(withoutCatch, count) < rules.bounceLimit) catchDay = i + 1;
      const rep = reputation(rate);
      return { day: i + 1, sends: count - start, rate, hold, reputation: count ? rep : null,
        inbox: count ? bounded(98 - rate * 2 - (hold ? 15 : 0)) : null };
    });
    return { days, firstHold, catchDay };
  }
  return { raw: project(rows, rawDaily), clean: project(cleaned, cleanDaily) };
}
