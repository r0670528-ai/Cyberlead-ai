import { Resolver } from 'node:dns/promises';

export function normalizeDomain(text) {
  const domain = text.trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/+$/, '');
  if (domain.length > 253 || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) return '';
  return domain.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    ? domain : '';
}

async function lookup(query) {
  try {
    return { records: await query(), unavailable: false };
  } catch (error) {
    return { records: [], unavailable: !['ENODATA', 'ENOTFOUND'].includes(error?.code) };
  }
}

function mxProvider(exchange) {
  const host = exchange.toLowerCase().replace(/\.$/, '');
  const belongsTo = (suffix) => host === suffix || host.endsWith('.' + suffix);
  if (belongsTo('google.com') || belongsTo('googlemail.com')) return 'Google Workspace';
  if (belongsTo('outlook.com')) return 'Microsoft 365';
  if (belongsTo('yandex.net')) return 'Yandex';
  return 'custom';
}

function checkMx(answer) {
  if (answer.unavailable) return { status: 'unknown' };
  if (answer.records.length === 1 && answer.records[0].priority === 0 && ['', '.'].includes(answer.records[0].exchange)) {
    return { status: 'missing', nullMx: true };
  }
  const hosts = answer.records.filter(({ exchange }) => exchange && exchange !== '.')
    .sort((a, b) => a.priority - b.priority);
  if (!hosts.length) return { status: 'missing' };
  const providers = [...new Set(hosts.map(({ exchange }) => mxProvider(exchange)))];
  return { status: 'ok', hosts, providers };
}

function checkTxt(answer, type) {
  if (answer.unavailable) return { status: 'unknown' };
  const spf = type === 'SPF';
  const version = spf ? /^v=spf1(?:\s|$)/i : /^v=DMARC1(?:\s*;|$)/i;
  const records = answer.records.map((chunks) => chunks.join('').trim()).filter((record) => version.test(record));
  if (!records.length) return { status: 'missing' };
  if (records.length > 1) return { status: 'warning', multiple: true };
  if (spf) return { status: 'ok' };
  const policy = records[0].match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\s*(?:;|$)/i)?.[1].toLowerCase();
  return { status: !policy || policy === 'none' ? 'warning' : 'ok', policy };
}

export async function auditDomain(domain, { timeout = 2000, tries = 2, deadlineMs } = {}) {
  const resolver = new Resolver({ timeout, tries });
  const timer = deadlineMs === undefined ? undefined : setTimeout(() => resolver.cancel(), deadlineMs);
  try {
    const [mx, spf, dmarc] = await Promise.all([
      lookup(() => resolver.resolveMx(domain)),
      lookup(() => resolver.resolveTxt(domain)),
      lookup(() => resolver.resolveTxt('_dmarc.' + domain)),
    ]);
    const result = { mx: checkMx(mx), spf: checkTxt(spf, 'SPF'), dmarc: checkTxt(dmarc, 'DMARC') };
    const checks = Object.values(result);
    const verdict = checks.some(({ status }) => status === 'missing') ? 'missing'
      : checks.some(({ status }) => status !== 'ok') ? 'warning' : 'ok';
    return { ...result, verdict };
  } finally {
    clearTimeout(timer);
  }
}
