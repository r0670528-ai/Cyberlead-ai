import { Resolver } from 'node:dns/promises';
import { auditDomain as assessDomain, mxResult } from '../../core/dns.js';

export function normalizeDomain(text) {
  const domain = text.trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/+$/, '');
  if (domain.length > 253 || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) return '';
  return domain.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    ? domain : '';
}

async function resolve(resolver, name, type) {
  try {
    const records = await (type === 'MX' ? resolver.resolveMx(name) : resolver.resolveTxt(name));
    return { status: 'ok', records };
  } catch (error) {
    const status = error?.code === 'ENOTFOUND' ? 'nxdomain' : error?.code === 'ENODATA' ? 'ok' : 'unknown';
    return { status, records: [] };
  }
}

export async function auditDomain(domain, { timeout = 1100, tries = 1, deadlineMs = 1600, selector } = {}) {
  const resolver = new Resolver({ timeout, tries });
  const timer = deadlineMs === undefined ? undefined : setTimeout(() => resolver.cancel(), deadlineMs);
  try {
    return await assessDomain(domain, {
      deadlineMs,
      selectors: selector ? [selector] : ['default','google','selector1','selector2','s1','s2','k1'],
      lookup: (name,type) => resolve(resolver,name,type),
    });
  } finally {
    clearTimeout(timer);
  }
}

// A timed-out domain stays absent from the result and is held by mxApplied.
export async function recipientMX(domains, signal) {
  const results = new Map();
  if (!domains.size) return results;
  const resolver = new Resolver({timeout:900,tries:1});
  const deadline = Date.now()+2600;
  const timer = setTimeout(()=>resolver.cancel(),2600);
  const cancel = () => resolver.cancel();
  signal?.addEventListener('abort', cancel, {once:true});
  const hosts = domains.values();
  async function worker() {
    while (!signal?.aborted && Date.now()<deadline) {
      const domain = hosts.next().value;
      if (!domain) break;
      const mx = mxResult(await resolve(resolver,domain,'MX'));
      if (mx.status!=='error') results.set(domain,mx);
    }
  }
  try {
    await Promise.all(Array.from({length:Math.min(domains.size,10)},worker));
    return results;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort',cancel);
  }
}
