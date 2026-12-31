import rules from './rules/complianceRules.json' with { type: 'json' };

export async function dns(name, type, signal) {
  // Never forward raw CSV fields, email addresses or URL components to DoH.
  if (!['MX','TXT'].includes(type) || typeof name !== 'string' || name.length > 253 ||
      !/^(?:(?:_dmarc|[a-z0-9_-]{1,63}\._domainkey)\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(name)) {
    throw new Error('Invalid DNS query');
  }
  const request = new URL('https://cloudflare-dns.com/dns-query');
  request.search = new URLSearchParams({ name, type });
  const controller = new AbortController();
  const abort = () => controller.abort();
  const timeout = setTimeout(abort, 6500);
  if (signal?.aborted) abort();
  else signal?.addEventListener('abort', abort, { once: true });
  try {
    const response = await fetch(request, {
      headers: { Accept: 'application/dns-json' },
      signal: controller.signal, credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error',
    });
    if (!response.ok) throw new Error('DNS service returned HTTP ' + response.status);
    const result = await response.json();
    if (![0, 3].includes(result.Status) || result.TC) throw new Error('DNS query could not be verified');
    const code = type === 'MX' ? 15 : 16;
    return { status: result.Status === 3 ? 'nxdomain' : 'ok',
      records: (result.Answer ?? []).filter((answer) => answer.type === code).map((answer) => answer.data) };
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener('abort', abort);
  }
}

function provider(host) {
  const on = (suffix) => host === suffix || host.endsWith('.' + suffix);
  if (on('google.com') || on('googlemail.com')) return 'Google Workspace';
  if (on('outlook.com')) return 'Microsoft 365';
  if (on('yandex.net')) return 'Yandex';
  return 'custom';
}

const mailHost = value => typeof value === 'string' && value.length <= 253 &&
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(value);

function assessMx(answer) {
  if (answer?.status === 'nxdomain') return { status:'missing' };
  const unknown = { status:'unknown' };
  if (answer?.status !== 'ok' || !Array.isArray(answer.records)) return unknown;
  const records = [];
  for (const raw of answer.records) {
    let {priority,exchange} = raw ?? {};
    if (typeof raw === 'string') {
      const match = /^(\d{1,5})\s+(\S+)$/.exec(raw.trim());
      if (!match) return unknown;
      priority = Number(match[1]);
      exchange = match[2];
    }
    if (!Number.isInteger(priority) || priority < 0 || priority > 65535) return unknown;
    if (priority === 0 && ['', '.'].includes(exchange) && answer.records.length === 1) {
      return { status:'missing', nullMx:true };
    }
    if (typeof exchange !== 'string' || !mailHost(exchange.replace(/\.$/,''))) return unknown;
    records.push({priority,exchange});
  }
  const hosts = records.filter(({ exchange }) => exchange && exchange !== '.')
    .map(({ exchange, priority }) => ({ exchange: exchange.toLowerCase().replace(/\.$/, ''), priority }))
    .sort((a, b) => a.priority - b.priority);
  if (!hosts.length) return { status: 'missing' };
  return { status: 'ok', hosts, providers: [...new Set(hosts.map(({ exchange }) => provider(exchange)))] };
}

export function mxResult(answer) {
  if (answer?.status === 'nxdomain') return { status: 'nxdomain' };
  const mx = assessMx(answer);
  if (mx.status === 'unknown') return { status: 'error' };
  if (mx.status !== 'ok') return { status: mx.nullMx ? 'null' : 'missing' };
  const [label] = mx.providers;
  const provider = mx.providers.length !== 1 ? 'Other' : label === 'Microsoft 365'
    ? 'Microsoft 365 / EOP' : label === 'Google Workspace' ? label : 'Other';
  return { status: 'found', provider, hosts: mx.hosts.map(({ exchange }) => exchange) };
}

function txtRecords(answer) {
  if (answer?.status === 'nxdomain') return [];
  if (answer?.status !== 'ok' || !Array.isArray(answer.records)) return null;
  const result = [];
  for (const raw of answer.records) {
    // Node returns arrays of TXT chunks, DoH returns one or more quoted strings.
    let text;
    if (Array.isArray(raw) && raw.every(s=>typeof s==='string')) text = raw.join('');
    else if (typeof raw === 'string') {
      text = raw.trim();
      if (text.startsWith('"')) {
        if (!/^(?:"[^"]*"\s*)+$/.test(text)) return null;
        text = text.slice(1,-1).replace(/"\s*"/g,'');
      }
    } else return null;
    result.push(text.trim());
  }
  return result;
}

const hostname = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/i;
const quote = text => '"' + (text.length > 80 ? text.slice(0,79) + '…' : text) + '"';
function target(value) {
  if (value.length > 253) return false;
  // Only the macro letters permitted in SPF domain-specs. A replacement
  // must still fit a complete DNS name after expansion.
  const expanded = value.replace(/%\{[slodipvh]\d*r?[.\-+,/_=]*\}/gi,'macro');
  return hostname.test(expanded);
}

function spfTerm(term) {
  const modifier = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(term);
  if (modifier) return /^(?:redirect|exp)$/i.test(modifier[1]) ? target(modifier[2]) :
    Boolean(modifier[2]) && !/[%{}]/.test(modifier[2]);
  const [, name, value, cidr] = /^[-~+?]?([a-z0-9]+)(?::((?:[^/%]|%\{[^}]*\})*))?((?:\/.*)?)$/i.exec(term) ?? [];
  const kind = name?.toLowerCase();
  const prefix = (text, max) => !text || (/^\/\d{1,3}$/.test(text) && Number(text.slice(1)) <= max);
  if (kind === 'all') return value === undefined && !cidr;
  if (['include','exists'].includes(kind)) return !cidr && target(value ?? '');
  if (kind === 'ptr') return !cidr && (value === undefined || target(value));
  if (['a','mx'].includes(kind)) {
    const [, v4, v6] = /^(\/\d+)?(?:\/(\/\d+))?$/.exec(cidr) ?? [null, '/x'];
    return (value === undefined || target(value)) && prefix(v4,32) && prefix(v6,128);
  }
  if (kind === 'ip4') return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value ?? '') && value.split('.').every(n => (n.length === 1 || n[0] !== '0') && Number(n) <= 255) && prefix(cidr,32);
  if (kind === 'ip6') {
    try { return /^[0-9a-f:.]+$/i.test(value ?? '') && Boolean(new URL('http://[' + value + ']/')) && prefix(cidr,128); }
    catch { return false; }
  }
  return false;
}

// One malformed term makes receivers return permerror for the whole record.
function spfIssue(record) {
  const terms = record.split(/\s+/).slice(1).filter(Boolean);
  if (!terms.length) return 'Invalid empty SPF policy';
  const seen = new Set();
  for (const term of terms) {
    const key = term.match(/^(exp|redirect)=/i)?.[1]?.toLowerCase() ||
      (/^[-~+?]?all$/i.test(term) ? 'all' : '');
    if (key && seen.has(key)) return 'Duplicate SPF term ' + quote(key);
    if (key) seen.add(key);
  }
  const i = terms.findIndex(term => !spfTerm(term));
  if (i < 0) {
    // RFC 7208 allows 10 lookups. Direct terms alone can exceed it. Terms after
    // "all" are never evaluated, and "all" also disables redirect.
    const end = terms.findIndex(term => /^[-~+?]?all$/i.test(term));
    const lookups = (end < 0 ? terms : terms.slice(0,end)).filter(term =>
      /^[-~+?]?(?:include|a|mx|ptr|exists)(?:[:/]|$)/i.test(term) || (end < 0 && /^redirect=/i.test(term))).length;
    return lookups > 10 ? 'Invalid SPF policy: ' + lookups + ' DNS lookups exceed the limit of 10' : '';
  }
  const next = terms[i + 1];
  if (next && !spfTerm(next) && /^[-~+?]?(?:include|exists|redirect|exp|a|mx|ptr|ip4|ip6)[:=]/i.test(terms[i]) &&
      spfTerm(terms[i] + next)) return 'Remove the space in ' + quote(terms[i] + ' ' + next);
  return 'Invalid SPF term ' + quote(terms[i]);
}

// Receivers silently drop unusable report addresses, so no reports ever arrive.
function reportIssue(record) {
  const tags = new Set();
  for (const part of record.split(';').slice(1)) {
    if (!part.trim()) continue;
    const pair = /^\s*([a-z][a-z0-9_-]*)\s*=\s*(.+?)\s*$/i.exec(part);
    if (!pair || !pair[2].trim()) {
      if (/^\s*(rua|ruf)\s*=/i.test(part)) return 'Invalid '+part.trim().slice(0,3).toLowerCase()+' address';
      return 'Invalid DMARC tag';
    }
    const key = pair[1].toLowerCase();
    if (tags.has(key)) return 'Duplicate DMARC tag ' + quote(key);
    tags.add(key);
    if (key === 'ri' && !/^\d+$/.test(pair[2])) return 'Invalid DMARC report interval';
    if (key === 'fo' && !/^[01ds](?::[01ds])*$/i.test(pair[2])) return 'Invalid DMARC failure option';
    if (['adkim','aspf'].includes(key) && !/^[rs]$/i.test(pair[2])) return 'Invalid alignment mode';
    if (['sp','np'].includes(key) && !/^(?:none|quarantine|reject)$/i.test(pair[2])) return 'Invalid DMARC subdomain policy';
    const [, tag, list] = /^\s*(rua|ruf)\s*=(.*)$/is.exec(part) ?? [];
    if (!tag) continue;
    for (const raw of list.split(',')) {
      const uri = raw.trim();
      const [, address] = /^mailto:([^\s@!]+@[^\s@!]+?)(?:!\d+[kmgt]?)?$/i.exec(uri) ?? [];
      const [local,host] = address?.split('@') ?? [];
      if (!address || address.length>254 || local.length>64 || !mailHost(host) ||
          !/^[a-z0-9_+%-]+(?:\.[a-z0-9_+%-]+)*$/i.test(local) || /%(?![0-9a-f]{2})/i.test(local)) {
        return 'Invalid ' + tag.toLowerCase() + ' address ' + quote(uri) + '. Use mailto:name@example.com';
      }
    }
  }
  return '';
}

function assessPolicy(answer, spf, strictSpf) {
  const text = txtRecords(answer);
  if (!text) return { status:'unknown' };
  const version = spf ? /^v=spf1(?:\s|$)/i : /^v=DMARC1(?:\s*;|$)/i;
  const records = text.filter((record) => version.test(record));
  if (!records.length) return { status: 'missing' };
  if (records.length > 1) return { status: 'warning', multiple: true };
  if (spf) {
    const qualifier = records[0].match(/(?:^|\s)([-~+?]?)all(?:\s|$)/i)?.[1];
    const issue = spfIssue(records[0]);
    return { status: !issue && (!strictSpf || ['-', '~'].includes(qualifier)) ? 'ok' : 'warning', qualifier, ...(issue && { issue }) };
  }
  const values = key => records[0].split(';').map(part => part.trim().toLowerCase())
    .filter(part => part.split('=')[0].trim() === key).map(part => part.slice(part.indexOf('=') + 1).trim());
  const policies = values('p'), pct = values('pct');
  const policy = policies.length === 1 ? policies[0] : '';
  const strict = rules.strictPolicies.includes(policy) && (!pct.length || (pct.length === 1 && pct[0] === '100'));
  const issue = reportIssue(records[0]);
  return { status: strict && !issue ? 'ok' : 'warning', policy, strict, ...(issue && { issue }) };
}

// A selector lookup can show a published key, never prove a message was signed.
function assessDkim(answer, selector) {
  const text = txtRecords(answer);
  if (!text) return { selector, status:'unknown' };
  const keys = text.filter(record => /(?:^|;)\s*p\s*=/i.test(record));
  if (!keys.length) return { selector, status:'missing' };
  const parts = keys[0].split(';').map(tag=>tag.trim());
  const versions = parts.filter(tag=>/^v\s*=/i.test(tag));
  const p = parts.filter(tag=>/^p\s*=/i.test(tag));
  const published = keys.length===1 && p.length===1 &&
    (!versions.length || (versions.length===1 && /^v\s*=\s*DKIM1$/i.test(parts[0]))) &&
    /^p=[a-z0-9+/]+={0,2}$/i.test(p[0].replace(/\s/g,''));
  return { selector, status:published ? 'published' : 'invalid' };
}

export async function auditDomain(domain, { lookup = dns, strictSpf = true, selectors = [] } = {}) {
  const probes = [...new Set(selectors)].filter(s=>/^[a-z0-9][a-z0-9_-]{0,62}$/i.test(s)).slice(0,8);
  const query = async (name,type) => lookup(name,type);
  const [mx, spf, dmarc, ...keys] = await Promise.allSettled([
    query(domain, 'MX'), query(domain, 'TXT'), query('_dmarc.' + domain, 'TXT'),
    ...probes.map(selector=>query(selector+'._domainkey.'+domain,'TXT')),
  ]);
  const answer = (result) => result.status === 'fulfilled' ? result.value : { status: 'unknown', records: [] };
  const result = {
    mx: assessMx(answer(mx)), spf: assessPolicy(answer(spf), true, strictSpf),
    dmarc: assessPolicy(answer(dmarc), false, strictSpf),
  };
  const checks = Object.values(result);
  const verdict = checks.some(({ status }) => status === 'missing') ? 'missing'
    : checks.some(({ status }) => status !== 'ok') ? 'warning' : 'ok';
  if (probes.length) {
    result.dkim = keys.map((key,i)=>assessDkim(answer(key),probes[i]));
    if (verdict==='ok' && !result.dkim.some(key=>key.status==='published')) return { ...result, verdict:'warning' };
  }
  return { ...result, verdict };
}
