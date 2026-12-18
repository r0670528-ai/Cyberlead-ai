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

export function assessContact(raw, email, mx, now) {
  const role = roles.has(email.split('@')[0].split('+')[0].replace(/[._-]/g, ''));
  const catchAll = /^(?:true|yes|1)$/i.test(raw.catchAll) || [raw.catchAll, raw.verification].some(value =>
    /^(?:catch|accept)[\s_-]*all(?:\s+domain)?$/i.test(value));
  const verified = /^(valid|verified|deliverable)$/i.test(raw.verification);
  const knownBad = /^(?:invalid|undeliverable|hard[ _-]?bounce[d]?|bounced|mailbox not found)$/i.test(raw.verification);
  const domainSignal = [raw.domainStatus, raw.verification].join(' ');
  const parked = /\b(?:parked|domain for sale|parking page)\b/i.test(domainSignal) && !/\bnot parked\b/i.test(domainSignal);
  const dead = /\b(?:nxdomain|dead|expired domain|domain expired|null mx|domain not found|nonexistent)\b/i.test(domainSignal) ||
    /^(?:expired|inactive|offline permanently|closed)$/i.test(raw.domainStatus);
  const timestamp = Date.parse(raw.verifiedAt);
  const stale = Number.isFinite(timestamp) && now - timestamp > rules.staleDays * 86400000;
  const catchScore = catchAll ? Math.min(100, 50 + 20 * Number(role) + 15 * Number(stale) +
    15 * Number(mx?.status !== 'found') + 10 * Number(!raw.linkedin)) : null;
  return { role, catchAll, catchScore, quarantine: role || catchAll, verified, knownBad, parked, dead, stale };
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
