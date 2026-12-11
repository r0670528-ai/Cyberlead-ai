export async function dns(name, type, signal) {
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
      signal: controller.signal, credentials: 'omit', referrerPolicy: 'no-referrer',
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

function assessMx(answer) {
  if (answer.status === 'unknown') return { status: 'unknown' };
  const records = answer.records.map((record) => {
    if (typeof record === 'object') return record;
    const [priority, exchange] = record.trim().split(/\s+/);
    return { priority: Number(priority), exchange };
  });
  if (records.length === 1 && records[0].priority === 0 && ['', '.'].includes(records[0].exchange)) {
    return { status: 'missing', nullMx: true };
  }
  const hosts = records.filter(({ exchange }) => exchange && exchange !== '.')
    .map(({ exchange, priority }) => ({ exchange: exchange.toLowerCase().replace(/\.$/, ''), priority }))
    .sort((a, b) => a.priority - b.priority);
  if (!hosts.length) return { status: 'missing' };
  return { status: 'ok', hosts, providers: [...new Set(hosts.map(({ exchange }) => provider(exchange)))] };
}

export function mxResult(answer) {
  if (answer.status === 'nxdomain') return { status: 'nxdomain' };
  const mx = assessMx(answer);
  if (mx.status === 'unknown') return { status: 'error' };
  if (mx.status !== 'ok') return { status: mx.nullMx ? 'null' : 'missing' };
  const [label] = mx.providers;
  const provider = mx.providers.length === 1 && ['Google Workspace', 'Microsoft 365'].includes(label)
    ? label : 'Custom/Gateway';
  return { status: 'found', provider, hosts: mx.hosts.map(({ exchange }) => exchange) };
}

function assessPolicy(answer, spf, strictSpf) {
  if (answer.status === 'unknown') return { status: 'unknown' };
  const version = spf ? /^v=spf1(?:\s|$)/i : /^v=DMARC1(?:\s*;|$)/i;
  const records = answer.records.map((record) => (Array.isArray(record) ? record.join('') :
    record.replace(/"\s*"/g, '').replace(/^"|"$/g, '')).trim()).filter((record) => version.test(record));
  if (!records.length) return { status: 'missing' };
  if (records.length > 1) return { status: 'warning', multiple: true };
  if (spf) {
    const qualifier = records[0].match(/(?:^|\s)([-~+?]?)all(?:\s|$)/i)?.[1];
    return { status: !strictSpf || ['-', '~'].includes(qualifier) ? 'ok' : 'warning', qualifier };
  }
  const policy = records[0].match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\s*(?:;|$)/i)?.[1].toLowerCase();
  return { status: !policy || policy === 'none' ? 'warning' : 'ok', policy };
}

export async function auditDomain(domain, { lookup = dns, strictSpf = true } = {}) {
  const [mx, spf, dmarc] = await Promise.allSettled([
    lookup(domain, 'MX'), lookup(domain, 'TXT'), lookup('_dmarc.' + domain, 'TXT'),
  ]);
  const answer = (result) => result.status === 'fulfilled' ? result.value : { status: 'unknown', records: [] };
  const result = {
    mx: assessMx(answer(mx)), spf: assessPolicy(answer(spf), true, strictSpf),
    dmarc: assessPolicy(answer(dmarc), false, strictSpf),
  };
  const checks = Object.values(result);
  const verdict = checks.some(({ status }) => status === 'missing') ? 'missing'
    : checks.some(({ status }) => status !== 'ok') ? 'warning' : 'ok';
  return { ...result, verdict };
}
