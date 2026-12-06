import { createHmac, timingSafeEqual } from 'node:crypto';
import { auditDomain, normalizeDomain } from '../lib/dns-audit.js';

const AUDITOR_URL = 'https://cyberlead.netlify.app';
const HELP = '👋 *CyberLead AI DNS & Deliverability Auditor*\nType `/cyberlead example.com` to check MX, SPF, and DMARC readiness for cold outbound.\n🌐 Full CSV & AI Variable Audit: ' + AUDITOR_URL;

function json(statusCode, body, headers = {}) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  };
}

function ephemeral(message, status = 200, headers) {
  return json(status, { response_type: 'ephemeral', text: message }, headers);
}

function signedBySlack(headers, body, secret) {
  const timestamp = headers['x-slack-request-timestamp'];
  const signature = headers['x-slack-signature'];
  if (typeof timestamp !== 'string' || !/^\d{1,12}$/.test(timestamp)) return false;
  if (typeof signature !== 'string' || !/^v0=[a-f0-9]{64}$/.test(signature)) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
  const expected = createHmac('sha256', secret).update(`v0:${timestamp}:`).update(body).digest();
  return timingSafeEqual(expected, Buffer.from(signature.slice(3), 'hex'));
}

function mxLine({ status, nullMx, providers, hosts }) {
  if (status === 'unknown') return '⚠️ *MX:* Lookup timed out or failed. Try again.';
  if (nullMx) return '❌ *MX:* Null MX. This domain explicitly does not accept incoming mail.';
  if (status === 'missing') return '❌ *MX:* No explicit MX records found.';
  const providerNames = providers.map((provider) => provider === 'custom' ? 'Custom / gateway' : provider);
  const sample = hosts.slice(0, 4).map(({ priority, exchange }) => {
    const hostname = exchange.replace(/[^a-z0-9.-]/gi, '?');
    return `\`${priority} ${hostname}\``;
  });
  if (hosts.length > sample.length) sample.push(`+ ${hosts.length - sample.length} more`);
  return `✅ *MX:* ${providerNames.join(', ')}\n${sample.join(', ')}`;
}

function txtLine({ status, multiple, policy }, type) {
  if (status === 'unknown') return `⚠️ *${type}:* Lookup timed out or failed. Try again.`;
  if (status === 'missing') return `❌ *${type}:* Record not found.`;
  if (multiple) return `⚠️ *${type}:* Multiple records found. Review the DNS configuration.`;
  if (type === 'SPF') return '✅ *SPF:* Found `v=spf1`.';
  if (!policy) return '⚠️ *DMARC:* Found `v=DMARC1`, but the `p=` policy is missing or invalid.';
  if (policy === 'none') return '⚠️ *DMARC:* `p=none` (monitoring only).';
  return `✅ *DMARC:* \`p=${policy}\`.`;
}

function report(domain, { mx, spf, dmarc, verdict }) {
  const summary = {
    ok: '✅ DNS baseline checks passed. Confirm DKIM and alignment in a test email before sending.',
    missing: '❌ DNS baseline incomplete. Review the missing records before sending.',
    warning: '⚠️ DNS readiness is only partially confirmed. Review the warnings and run the check again.',
  };
  return [
    `🔍 *CyberLead AI DNS audit* · \`${domain}\``,
    mxLine(mx),
    txtLine(spf, 'SPF'),
    txtLine(dmarc, 'DMARC'),
    '*Deliverability verdict*\n' + summary[verdict],
    'DNS checks cannot predict inbox placement.',
    `🌐 <${AUDITOR_URL}|Full CSV and AI variable audit> · <${AUDITOR_URL}/#pricing|Order a verified B2B list or Instantly/DNS setup>`,
  ].join('\n\n');
}

export const handler = async (event, context) => {
  if (event.httpMethod !== 'POST') return ephemeral('Use POST for Slack slash commands.', 405, { Allow: 'POST' });
  const headers = Object.fromEntries(Object.entries(event.headers ?? {})
    .map(([name, value]) => [name.toLowerCase(), value]));
  if (!/^application\/x-www-form-urlencoded(?:\s*;|$)/i.test(headers['content-type'] ?? '')) {
    return ephemeral('Expected an application/x-www-form-urlencoded request.', 415);
  }
  const secret = process.env.SLACK_SIGNING_SECRET?.trim();
  if (!secret) return ephemeral('The Slack signing secret is not configured.', 503);
  if (typeof event.body !== 'string') return ephemeral('Missing Slack request body.', 400);
  const body = event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body;
  if (!signedBySlack(headers, body, secret)) return ephemeral('Invalid Slack request signature.', 401);

  const fields = new URLSearchParams(body);
  if (fields.get('ssl_check') === '1') return json(200, { ok: true });
  const text = fields.get('text')?.trim() ?? '';
  if (!text || text.toLowerCase() === 'help') return ephemeral(HELP);
  const domain = normalizeDomain(text);
  if (!domain) return ephemeral('Enter a domain or a home-page URL, for example `/cyberlead example.com`.');

  // Leave room for transport and startup in Slack's three-second response window.
  const result = await auditDomain(domain, { timeout: 1100, tries: 1, deadlineMs: 1800 });
  return json(200, { response_type: 'in_channel', text: report(domain, result) });
};
