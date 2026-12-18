import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const files = new Map([
  ['/', 'index.html'], ['/auditor', 'auditor/index.html'], ['/auditor/', 'auditor/index.html'],
  ['/styles.css', 'styles.css'], ['/favicon.svg', 'favicon.svg'],
  ...['app.js', 'qa.js', 'workspace.js', 'core/auditorEngine.js', 'core/csv.js', 'core/dns.js', 'core/spamShield.js',
    'assets/ember.css', 'assets/mascot.css', 'assets/mascot.js', 'assets/home.js',
    'assets/motion.js', 'assets/intro.js', 'auditor/companion.js', 'auditor/companion.css',
    'core/platformAdapter.js', 'core/complianceShield.js', 'core/proof.js', 'core/rules/complianceRules.json',
    'auditor/pro.js', 'auditor/pro.css', 'auditor/bootstrap.js', 'auditor/v25.js', 'auditor/shell.js',
    ...['inter', 'jetbrains-mono'].flatMap(font => ['latin', 'cyrillic'].map(lang =>
      'assets/fonts/' + font + '-' + lang + '.woff2')),
  ].map((file) => ['/' + file, file]),
]);
const types = { json: 'application/json; charset=utf-8', html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', svg: 'image/svg+xml', woff2: 'font/woff2' };
const port = Number(process.env.CYBERLEAD_PREVIEW_PORT || 4185);

createServer(async (request, response) => {
  const route = new URL(request.url, 'http://localhost').pathname;
  if (route === '/api/clay-webhook' && request.method === 'POST') {
    // This handler requires the same opt-in access key as the Netlify branch.
    const { handler } = await import('./netlify/functions/clay-webhook.js');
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
      'Content-Type': types[file.split('.').at(-1)],
      'Cache-Control': 'no-store',
      'X-Robots-Tag': 'noindex',
    }).end(request.method === 'HEAD' ? undefined : data);
  } catch { response.writeHead(404).end('Not found'); }
}).listen(port, '127.0.0.1', () => {
  console.log('CyberLead v3.0 preview: http://127.0.0.1:' + port);
});
