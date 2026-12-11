import { Resolver } from 'node:dns/promises';
import { auditDomain as assessDomain } from '../../core/auditorEngine.js';

export function normalizeDomain(text) {
  const domain = text.trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/+$/, '');
  if (domain.length > 253 || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) return '';
  return domain.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    ? domain : '';
}

export async function auditDomain(domain, { timeout = 2000, tries = 2, deadlineMs } = {}) {
  const resolver = new Resolver({ timeout, tries });
  const timer = deadlineMs === undefined ? undefined : setTimeout(() => resolver.cancel(), deadlineMs);
  try {
    return await assessDomain(domain, {
      strictSpf: false,
      async lookup(name, type) {
        try {
          const records = await (type === 'MX' ? resolver.resolveMx(name) : resolver.resolveTxt(name));
          return { status: 'ok', records };
        } catch (error) {
          const status = error?.code === 'ENOTFOUND' ? 'nxdomain' : error?.code === 'ENODATA' ? 'ok' : 'unknown';
          return { status, records: [] };
        }
      },
    });
  } finally {
    clearTimeout(timer);
  }
}
