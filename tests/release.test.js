// Run separately from parallel unit tests so the timing threshold has a clear meaning.
import test from 'node:test';
import assert from 'node:assert/strict';
import { Resolver } from 'node:dns/promises';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { pathToFileURL } from 'node:url';
import { files } from '../static-files.js';
import { auditCSV, auditUpload, fileLimit, InputError } from '../netlify/lib/bot-engine.js';

test('Netlify CI omits only a pre-existing dist/netlify.toml and preserves the root config', t => {
  const dir = mkdtempSync(join(tmpdir(), 'cyberlead-publish-'));
  t.after(() => rmSync(dir, {recursive:true,force:true}));
  const dist = join(dir,'dist');
  mkdirSync(dist);
  copyFileSync('publish-static.js',join(dir,'publish-static.js'));
  writeFileSync(join(dir,'package.json'),'{"type":"module"}');
  writeFileSync(join(dir,'static-files.js'),"export const files = new Map([['/', 'index.html']]);");
  writeFileSync(join(dir,'index.html'),'fixture');
  writeFileSync(join(dir,'netlify.toml'),'root config');
  const config = join(dist,'netlify.toml');
  writeFileSync(config,'injected copy');
  const build = netlify => spawnSync(process.execPath,['publish-static.js'],{
    cwd:dir, encoding:'utf8', env:{...process.env,CI:'true',NETLIFY:String(netlify)}
  });
  assert.match(build(false).stderr,/Unexpected publish entry: netlify\.toml/);
  assert(existsSync(config));
  const result = build(true);
  assert.equal(result.status,0,result.stderr);
  assert.deepEqual(readdirSync(dist),['index.html']);
  assert.equal(readFileSync(join(dir,'netlify.toml'),'utf8'),'root config');
  writeFileSync(join(dist,'private.txt'),'fixture');
  assert.match(build(true).stderr,/Unexpected publish entry: private\.txt/);
  assert(existsSync(join(dist,'private.txt')));
});

test('The publish tree is an exact copy of the public allowlist and contains no map references', () => {
  const expected = new Set(files.values());
  const actual = new Set();
  for (const entry of readdirSync('dist',{recursive:true,withFileTypes:true})) {
    if (entry.isDirectory()) continue;
    assert(entry.isFile());
    const path = join(entry.parentPath,entry.name);
    const name = relative('dist',path).replaceAll('\\','/');
    const bytes = readFileSync(path);
    assert(expected.has(name),name);
    assert(!/\.map$/i.test(name) && !/source[M]appingURL\s*=/i.test(bytes.toString('latin1')),name);
    assert(bytes.equals(readFileSync(name)),name);
    actual.add(name);
  }
  assert.deepEqual(actual,expected);
  for (const url of ['/','/auditor','/auditor/','/privacy','/terms']) assert(actual.has(files.get(url)));
});

test('Netlify workers are explicitly included and follow the package module format', () => {
  const toml = readFileSync('netlify.toml','utf8');
  assert.match(toml,/\[functions\]\s+directory = "netlify\/functions"/);
  for (const name of ['telegram','slack-files-background']) {
    const opts = toml.split('[functions.' + name + ']')[1].split(/\r?\n\[/)[0];
    assert.match(opts,/included_files = \["netlify\/lib\/csv-worker\.js", "core\/\*\*"\]/);
  }
  const worker = readFileSync('netlify/lib/csv-worker.js','utf8');
  assert.doesNotMatch(worker,/postMessage\(\{result:\s*await/);
  assert.match(readFileSync('core/auditorEngine.js','utf8'),/import \{ CSV \} from '\.\/csv\.js'/);
});

test('Published engine parses and audits 50,000 records under one second with exact campaign allowlists', async t => {
  const {CSV, detect, run, campaignSuppression, buildExport, checkedCSV} =
    await import(pathToFileURL(join(process.cwd(),'dist/core/auditorEngine.js')));
  const statuses = ['verified','spamtrap','abuse','do_not_mail','disposable','catch_all','unknown','valid','risky','hard_bounce'];
  const expected = [], input = ['Email,First Name,Company,Email Status'];
  for (let i=0; i<50000; i++) {
    const email = 'person'+i+'@company'+i+'.example';
    input.push(email+',Ana,"Team, '+i+' LLC",'+statuses[i%10]);
    if (i%10===0 || i%10===7) expected.push(email);
  }
  const text = '\uFEFF' + input.join('\r\n');
  const start = performance.now();
  const {data,errors} = CSV.parse(text,{skipEmptyLines:'greedy'});
  const mapping = detect(data.shift());
  const rows = run(data, mapping, {strictVerification:true, cap:1, normalize:true},campaignSuppression());
  const elapsed = performance.now()-start;
  t.diagnostic('Parse + detect + audit: '+elapsed.toFixed(1)+' ms');
  assert.deepEqual(errors,[]);
  assert.equal(rows.length,50000);
  for(const row of rows) {
    const i = row.index%10;
    const status = [0,7].includes(i) ? 'Ready' : [5,6,8].includes(i) ? 'Manual Review' : 'Excluded';
    assert.equal(row.status,status, String(row.index));
  }
  for (const platform of ['instantly','smartlead']) {
    const {csv} = checkedCSV(CSV,buildExport(rows,'instantly',false,platform));
    const parsed = CSV.parse(csv);
    assert.deepEqual(parsed.errors,[]);
    assert.deepEqual(parsed.data.slice(1).map(cells=>cells[0]),expected);
  }
  assert(elapsed<1000,'50k time budget exceeded: '+elapsed.toFixed(1)+' ms');
});

test('Bot rejects oversized HTTP declarations before reading and enforces the paid row ceiling',async t=>{
  let cancelled = false;
  t.mock.method(globalThis,'fetch',async()=>new Response(new ReadableStream({
    cancel(){cancelled=true;}
  }),{headers:{'content-length':String(fileLimit+1)}}));
  await assert.rejects(auditUpload('https://files.example/large.csv',{},'Agency'),/15 MiB/);
  assert(cancelled);
  await assert.rejects(auditCSV('Email\n'+'x\n'.repeat(100001),'Pro'),/100,000/);
});

test('A stalled MX resolver cannot keep the CSV worker alive beyond the real ten-second deadline', {timeout:15000},async t=>{
  let called = false;
  t.mock.method(Resolver.prototype,'resolveMx',()=>{called=true;return new Promise(()=>{});});
  const start=performance.now();
  await assert.rejects(auditCSV('Email,First Name,Company,Email Status\nanna@probe.example,Anna,Team,verified','Pro'),
    e=>e instanceof InputError && /10 seconds/.test(e.message));
  const elapsed=performance.now()-start;
  t.diagnostic('Deadline including worker shutdown: '+elapsed.toFixed(0)+' ms');
  assert(called);
  assert(elapsed>=9900 && elapsed<11000);
  const retry=await auditCSV('Email,Email Status\nanna@probe.example,invalid','Pro');
  assert.equal(retry.files.length,0);
});
