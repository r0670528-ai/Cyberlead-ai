import { createHash, timingSafeEqual } from 'node:crypto';
import { detect, run, campaignSuppression, parseBlocklist } from '../../core/auditorEngine.js';

const result = (statusCode, ok = false) => ({
  statusCode,
  headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  body: JSON.stringify({ ok }),
});
const hash = (value) => createHash('sha256').update(value).digest();

export async function handler(event) {
  if (event.httpMethod !== 'POST') return result(405);
  const access = process.env.CLAY_PREVIEW_ACCESS_KEY;
  if (!access || !/^\S{24,500}$/.test(access)) return result(503);
  const provided = Object.entries(event.headers ?? {}).find(([name]) => name.toLowerCase() === 'x-preview-access')?.[1];
  if (typeof provided !== 'string' || provided.length > 500 || !timingSafeEqual(hash(provided), hash(access))) return result(403);
  if (event.isBase64Encoded || typeof event.body !== 'string') return result(400);
  if (Buffer.byteLength(event.body) > 64000) return result(413);

  let url, lead, token, key;
  try {
    const input = JSON.parse(event.body);
    url = new URL(input.url);
    ({ lead, token, key } = input);
  } catch { return result(400); }
  if (url.origin !== 'https://api.clay.com' || url.username || url.password || url.search || url.hash ||
      !/^\/v3\/sources\/webhook\/[a-z0-9-]{8,200}\/?$/i.test(url.pathname) ||
      !lead || Array.isArray(lead) || typeof lead !== 'object' || typeof lead.Email !== 'string' ||
      Object.values(lead).some((value) => typeof value !== 'string') ||
      typeof token !== 'string' || token.length > 500 || typeof key !== 'string' || !/^[a-f0-9]{64}$/.test(key)) return result(400);
  // This is a separate, authenticated enrichment endpoint. A bare address is
  // supported, but supplied consent, verification and quarantine signals apply.
  const columns = Object.keys(lead);
  const mapping = detect(columns);
  mapping.email = columns.indexOf('Email');
  const blocklist = parseBlocklist((process.env.CYBERLEAD_BOT_SUPPRESSION || '').replace(/[\s,;]+/g, '\n'));
  if (blocklist.invalid.length) return result(503);
  const [row] = run([Object.values(lead)], mapping, {}, campaignSuppression(blocklist.entries));
  if (!row.emailDomain || row.status === 'Excluded' || row.quarantine || row.signals.review ||
      (row.mx && row.mx.status !== 'found')) return result(422);
  const headers = { 'Content-Type': 'application/json', 'x-clay-webhook-idempotency-key': key };
  if (token) headers['x-clay-webhook-auth'] = token;
  try {
    const upstream = await fetch(url, {
      method: 'POST', headers, body: JSON.stringify(lead), redirect: 'error', signal: AbortSignal.timeout(7500),
    });
    if (upstream.ok) return result(200, true);
    return result([401, 403, 404, 429].includes(upstream.status) ? upstream.status : 502);
  } catch { return result(502); }
}
