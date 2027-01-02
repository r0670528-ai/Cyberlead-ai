import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { files } from '../static-files.js';
import { dns } from '../core/dns.js';

const read = file => readFileSync(new URL('../' + file, import.meta.url), 'utf8');
const config = read('netlify.toml');

test('Only public files ship, with local Three.js and no source maps', () => {
  assert.match(config,/publish = "dist"/);
  for (const file of new Set(files.values())) {
    assert.doesNotMatch(file, /(^|\/)(?:node_modules|netlify|tests|work|api|\.\.)(\/|$)|\.map$/i);
    assert.doesNotMatch(read(file), /source[M]appingURL\s*=/i);
  }
  assert.doesNotMatch(read('assets/mascot.js'), /https?:\/\//);
  for (const name of ['three.core.min.js','three.module.min.js','LICENSE'])
    assert(files.has('/assets/vendor/three-0.179.1/' + name));
});

test('Static CSP allows local modules and the exact print stylesheet with only the public HUD script hash and dynamic CSS blocks', () => {
  const report = read('auditor/v25.js');
  const style = report.match(/<style>(.*?)<\/style>/)[1];
  const hash = 'sha256-' + createHash('sha256').update(style).digest('base64');
  const header = config.match(/Content-Security-Policy = "([^"]+)"/)[1];
  assert(header.includes("frame-ancestors 'none'"));
  assert(header.includes(hash) && report.includes(hash));
  for (const file of ['index.html','privacy.html','terms.html','auditor/index.html']) {
    const html = read(file);
    const meta = html.match(/Content-Security-Policy" content="([^"]+)"/)[1];
    assert(html.indexOf(meta) < html.indexOf('<link'));
    for (const policy of [header,meta]) {
      assert.match(policy,/script-src 'self';/);
      assert.match(policy,/font-src 'self';/);
      const css = "style-src-elem 'self' 'unsafe-inline'; style-src-attr 'none';";
      assert(policy.includes(css));
      assert(policy.includes("script-src-elem 'self' 'sha256-BkKP2XO6WOEc3kXOiLr2ZoY83hamalKjPY9xBcbXVuw='; script-src-attr 'none';"));
      assert.doesNotMatch(policy.replace(css,''),/unsafe-inline|unsafe-eval|blob:|\*/);
    }
    if (file !== 'auditor/index.html') assert.match(meta,/connect-src 'self';/);
    else {
      assert.equal(header, meta + "; frame-ancestors 'none'");
      assert.match(meta,/connect-src 'self' https:\/\/cloudflare-dns\.com\/dns-query;/);
    }
  }
});

test('DNS accepts domain lookups only and never follows redirects or sends credentials', async t => {
  const calls = [];
  t.mock.method(globalThis,'fetch',async (url, options) => {
    calls.push({url,options});
    return Response.json({Status:0,Answer:[]});
  });
  for (const input of ['lead@example.com','a.example/secret','example.com?email=abc','a,b.example'])
    await assert.rejects(dns(input,'MX'),/Invalid DNS/);
  await assert.rejects(dns('example.com','MX&junk=1'),/Invalid DNS/);
  assert.equal(calls.length,0);
  await dns('_dmarc.example.com','TXT');
  await dns('example.com','MX');
  for (const {url,options} of calls) {
    assert.equal(url.origin+url.pathname,'https://cloudflare-dns.com/dns-query');
    assert.deepEqual([...url.searchParams.keys()],['name','type']);
    assert.equal(options.body,undefined);
    assert.equal(options.credentials,'omit');
    assert.equal(options.referrerPolicy,'no-referrer');
    assert.equal(options.redirect,'error');
  }
});

test('Terms and privacy ship as linked static pages without scripts or forms',()=>{
  for (const slug of ['privacy','terms']) {
    assert.equal(files.get('/'+slug),slug+'.html');
    assert(config.replace(/\r\n/g,'\n').includes('from = "/'+slug+'"\n  to = "/'+slug+'.html"\n  status = 200'));
    const page=read(slug+'.html');
    assert.doesNotMatch(page,/<(?:script|form|iframe)\b/i);
    assert(page.includes('<strong>CyberLead AI</strong><span>cyberleadai.com</span>'));
    assert(page.includes('mailto:info@cyberleadai.com'));
    for (const entry of ['index.html','auditor/index.html','privacy.html','terms.html']) {
      assert(read(entry).includes('href="/'+slug+'"'),entry);
    }
  }
  const policy=read('privacy.html');
  for(const detail of ['100% locally','Zero Data Retention','Saved baselines','Cloudflare DNS','Telegram','Slack','Clay','Pro activation']) {
    assert(policy.includes(detail),detail);
  }
});

test('Local landing metadata, navigation destinations and robots rules ship together',()=>{
  const home=read('index.html');
  assert.equal(files.get('/robots.txt'),'robots.txt');
  assert.match(read('robots.txt'),/^Allow: \/\s*$/m);
  assert.doesNotMatch(home,/noindex/i);
  assert.match(home,/rel="icon" href="\/favicon.svg"/);
  for(const name of ['title','description','site_name','url','image','image:alt']) {
    assert(home.includes('property="og:'+name+'" content="'),name);
  }
  assert.match(home,/name="twitter:card" content="summary_large_image"/);
  const imageURL=new URL(home.match(/property="og:image" content="([^"]+)"/)[1]);
  const image=readFileSync(new URL('../'+files.get(imageURL.pathname),import.meta.url));
  assert.deepEqual([image.readUInt32BE(16),image.readUInt32BE(20)],[1200,630]);
  for(const route of ['/','/auditor/','/privacy','/terms']) {
    const page=read(files.get(route));
    const base=new URL(route,'https://fixture.example');
    for (const [,tag,value] of page.matchAll(/<(a|link|img|script)\b[^>]*?\s(?:href|src)="([^"]+)"/gi)){
      const url=new URL(value,base);
      if(url.origin!==base.origin){
        assert.equal(tag,'a',value);
        assert(['https:','mailto:'].includes(url.protocol));
        continue;
      }
      const target=files.get(url.pathname);
      assert(target,route+' missing '+value);
      if(url.hash){
        const fragment=url.hash.slice(1);
        const html=read(target);
        const panel=target==='auditor/index.html' && html.includes('data-panel="'+fragment+'"') && html.includes('data-view="'+fragment+'"');
        assert(panel || html.includes('id="'+fragment+'"'),route+' missing '+url.hash);
      }
    }
  }
});

test('Web access route has a dedicated Netlify limit and no public CORS',()=>{
  const redirect=config.split('[[redirects]]').find(rule=>rule.includes('from = "/api/web-access"'));
  for(const part of ['[redirects.rate_limit]','window_size = 60','window_limit = 12','aggregate_by = ["ip", "domain"]']) assert(redirect.includes(part));
  assert.doesNotMatch(config,/Access-Control-Allow-Origin\s*=\s*"\*"/i);
});
