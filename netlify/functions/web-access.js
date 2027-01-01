import { createHash, timingSafeEqual } from 'node:crypto';

const response = (statusCode, error) => ({
  statusCode,
  headers: { 'Content-Type':'application/json', 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff' },
  body: JSON.stringify({pro:statusCode === 200, error}),
});
const digest = value => createHash('sha256').update(value).digest();
const validKey = /^CL-(?:PRO|AGENCY)-[a-zA-Z0-9_-]{24,128}$/;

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
  if (!validKey.test(key)) return response(403, 'invalid_key_format');
  const candidate = digest(key);
  return response(allowed.some(k=>timingSafeEqual(digest(k),candidate)) ? 200 : 403);
};
