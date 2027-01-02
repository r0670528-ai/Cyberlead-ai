import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

import { files } from './static-files.js';

// Mirror Netlify's global static headers, including directives unavailable in meta.
const config = await readFile(new URL('./netlify.toml', import.meta.url), 'utf8');
const section = config.split('[headers.values]')[1].split(/\r?\n\[/)[0];
const headers = Object.fromEntries([...section.matchAll(/^\s*([\w-]+)\s*=\s*"([^"]+)"\s*$/gm)]
  .map(([, name, value]) => [name,value]));
const types = { txt: 'text/plain; charset=utf-8', json: 'application/json; charset=utf-8', html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', svg: 'image/svg+xml', woff2: 'font/woff2' };
const port = Number(process.env.CYBERLEAD_PREVIEW_PORT || 4185);

export const server = createServer(async (request, response) => {
  const route = new URL(request.url, 'http://localhost').pathname;
  if (['/api/clay-webhook','/api/web-access'].includes(route) && request.method === 'POST') {
    const { handler } = route === '/api/web-access' ? await import('./netlify/functions/web-access.js')
      : await import('./netlify/functions/clay-webhook.js');
    const chunks = [];
    let size = 0;
    for await (const chunk of request) {
      size += chunk.length;
      if (size > 64000) { response.writeHead(413).end(); return; }
      chunks.push(chunk);
    }
    const result = await handler({ httpMethod: request.method, headers: request.headers, body: Buffer.concat(chunks).toString() });
    response.writeHead(result.statusCode, result.headers).end(result.body);
    return;
  }
  const file = files.get(route);
  if (!file) { response.writeHead(404).end('Not found'); return; }
  if (!['GET', 'HEAD'].includes(request.method)) { response.writeHead(405).end(); return; }
  try {
    const data = await readFile(fileURLToPath(new URL(file, import.meta.url)));
    response.writeHead(200, {
      ...headers,
      'Content-Type': types[file.split('.').at(-1)] || (file.endsWith('.png') ? 'image/png' : 'text/plain; charset=utf-8'),
      'Cache-Control': 'no-store',
      'X-Robots-Tag': 'noindex',
    }).end(request.method === 'HEAD' ? undefined : data);
  } catch { response.writeHead(404).end('Not found'); }
}).listen(port, '127.0.0.1', () => {
  console.log('CyberLead v3.2.5 preview: http://127.0.0.1:' + server.address().port);
});
