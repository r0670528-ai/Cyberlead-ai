import { isIP } from 'node:net';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const response = (statusCode, error) => ({
  statusCode,
  headers: { 'Content-Type':'application/json', 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff' },
  body: JSON.stringify({pro:statusCode === 200, error}),
});
const digest = value => createHash('sha256').update(value).digest();
const validKey = /^CL-(?:PRO|AGENCY)-[a-zA-Z0-9_-]{24,128}$/;

// Additional protection for warm instances, including the direct function route.
// Use only the platform connection address. Never retain addresses or keys.
const salt = randomBytes(32);
const attempts = new Map();
function limitAttempts(headers) {
  const ip = Object.entries(headers).find(([name]) => name.toLowerCase() === 'x-nf-client-connection-ip')?.[1];
  if (typeof ip !== 'string' || !isIP(ip)) return;
  const id = createHmac('sha256',salt).update(ip).digest('hex');
  const now = Date.now();
  // Entries are ordered by the start of their fixed window.
  for (const [key,bucket] of attempts) {
    if (bucket.until > now) break;
    attempts.delete(key);
  }
  let bucket = attempts.get(id);
  if (!bucket) {
    if (attempts.size >= 4096) attempts.delete(attempts.keys().next().value);
    bucket = {count:0,until:now+60000};
    attempts.set(id,bucket);
  }
  if (bucket.count >= 8) {
    const reply = response(429,'activation_throttled');
    reply.headers['Retry-After'] = String(Math.ceil((bucket.until-now)/1000));
    return reply;
  }
  bucket.count++;
}

// Separate high-entropy web keys. Never log the body or receive any CSV data.
export const handler = async event => {
  if (event.httpMethod !== 'POST') return response(405);
  const types = Object.entries(event.headers ?? {}).filter(([name]) => name.toLowerCase() === 'content-type');
  const type = types[0]?.[1];
  if (types.length !== 1 || typeof type !== 'string' || type.split(';',1)[0].trim().toLowerCase() !== 'application/json') {
    return response(415);
  }
  if (event.isBase64Encoded || typeof event.body !== 'string' || event.body.length > 200) return response(400);
  let key;
  try {
    const data = JSON.parse(event.body);
    if (Object.keys(data).length !== 1 || typeof data.key !== 'string') return response(400);
    key = data.key;
  } catch { return response(400); }
  const configured = process.env.CYBERLEAD_WEB_PRO_KEYS?.trim();
  if (!configured) return response(503, 'pro_not_configured');
  const allowed = configured.split(/[\s,]+/).filter(k=>validKey.test(k));
  if (!allowed.length) return response(503, 'pro_configuration_invalid');
  const limited = limitAttempts(event.headers);
  if (limited) return limited;
  if (!validKey.test(key)) return response(403, 'invalid_key_format');
  const candidate = digest(key);
  return response(allowed.some(k=>timingSafeEqual(digest(k),candidate)) ? 200 : 403);
};
