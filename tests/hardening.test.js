import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { detect, run, campaignSuppression, mailboxHashes } from '../core/auditorEngine.js';
import { buildExport, catchAllExportRows } from '../core/platformAdapter.js';
import { threatLevel } from '../core/complianceShield.js';
import { saveLocal, ledgerKey } from '../auditor/storage.js';
import { auditCSV, checkFile, downloadCSV, fileLimit } from '../netlify/lib/bot-engine.js';

const headers = ['Email','First Name','Company','Email Status'];
const record = status => [' Ana@Team.Example ','Ana','Team',status];
const audit = (status, options={}, stop=[]) => run([record(status)], detect(headers),
  {strictVerification:true,...options}, campaignSuppression(stop));

test('Catch-All reimport: normalized hash, explicit confirmation scoped to fresh verification', async () => {
  const hashes = await mailboxHashes([record('catch_all')],0);
  const hash = createHash('sha256').update('ana@team.example').digest('hex').slice(0,32);
  assert.equal(hashes.get('ana@team.example'), hash);
  const options = {mailboxHashes:hashes, exportedCatchAllHashes:new Set([hash])};
  const held = audit('verified',options);
  assert.equal(held[0].status,'Manual Review');
  assert.match(held[0].reasons.join(' '),/previously exported/i);
  assert.equal(catchAllExportRows(audit('catch_all'),'quarantine').length,1);
  assert.equal(catchAllExportRows(audit('catch_all'),'clay').length,0);
  assert.equal(catchAllExportRows(held,'review').length,1);
  for (const platform of ['instantly','smartlead']) {
    assert.equal(buildExport(held,'instantly',false,platform).data.length,0);
    const tampered = [{...held[0],status:'Ready',code:'',reasons:[]}];
    assert.equal(buildExport(tampered,'instantly',false,platform).data.length,0);
  }
  const confirmed = {...options,confirmedCatchAll:new Set([hash])};
  assert.equal(buildExport(audit('valid',confirmed),'instantly',false).data.length,1);
  for (const status of ['catch_all','invalid','spamtrap','risky','unknown','']) {
    assert.notEqual(audit(status,confirmed)[0].status,'Ready');
  }
  assert.equal(audit('valid',confirmed,['team.example'])[0].status,'Excluded');
  assert.equal(audit('valid',options)[0].status,'Manual Review');
});

test('Threat Level: modeled and measured bounce, flagged proportions, unknown vs missing DNS', () => {
  const clean = audit('valid');
  assert.equal(threatLevel([]).level,null);
  for (const [observed,level] of [[0,'Low'],[1,'Moderate'],[2,'High'],[5,'Critical']])
    assert.equal(threatLevel(clean,null,observed).level,level);
  const missing = {status:'missing'};
  assert.equal(threatLevel(clean,{spf:{status:'unknown'}}).level,'Low');
  assert.equal(threatLevel(clean,{spf:missing}).level,'Moderate');
  assert.equal(threatLevel(clean,{spf:missing,dmarc:missing}).level,'High');
  assert.equal(threatLevel(audit('hard_bounce')).level,'Critical');
  for(const status of ['spamtrap','abuse','abuse;opt_out']) {
    const flagged = audit(status)[0];
    for (const [n,level] of [[100,'Critical'],[1000,'High'],[1001,'Moderate']])
      assert.equal(threatLevel([flagged,...Array(n-1).fill(clean[0])]).level,level);
  }
  const flags = run([[...record('valid'),'yes']],detect([...headers,'Spam Trap']),{},campaignSuppression());
  assert.equal(threatLevel(flags).flagged,1);
});

test('Storage quota compacts oldest audits only and rolls back an impossible write', () => {
  const entry = updatedAt => ({updatedAt,credits:5,hard:1,dollars:3});
  const a = 'a'.repeat(64), b = 'b'.repeat(64), c = 'c'.repeat(64);
  const original = JSON.stringify({audits:{[a]:entry(20),[b]:entry(5),[c]:entry(30)},domains:{saved:true}});
  const values = new Map([[ledgerKey,original],['exportedCatchAllHashes','keep'],['blocklist','keep']]);
  const storage = {
    getItem:k=>values.get(k)??null,
    setItem(k,v) {
      const size = k===ledgerKey ? v.length : v.length + values.get(ledgerKey).length;
      if (size > original.length) throw new DOMException('Full','QuotaExceededError');
      values.set(k,v);
    },
  };
  assert.throws(()=>saveLocal('baseline','x'.repeat(2000),storage),/Full/);
  assert.equal(values.get(ledgerKey),original);
  saveLocal('setting','1',storage);
  const compact = JSON.parse(values.get(ledgerKey));
  assert.deepEqual(Object.keys(compact.audits),[a,c]);
  assert.equal(compact.archived.credits,5);
  assert.equal(compact.domains.saved,true);
  assert.equal(values.get('exportedCatchAllHashes'),'keep');
  assert.equal(values.get('blocklist'),'keep');
  assert.equal(values.get('setting'),'1');
  const next = JSON.parse(original);
  next.audits['d'.repeat(64)] = entry(40);
  saveLocal(ledgerKey,JSON.stringify(next),storage);
  assert.ok(JSON.parse(values.get(ledgerKey)).audits['d'.repeat(64)]);
});

test('Bots enforce file size on metadata, actual streamed bytes and direct UTF-8 input',async t=>{
  assert.equal(fileLimit,15*1024*1024);
  checkFile({name:'leads.csv',size:fileLimit});
  assert.throws(()=>checkFile({name:'leads.csv',size:fileLimit+1}),/15 MiB/);
  await assert.rejects(auditCSV('é'.repeat(fileLimit/2+1),'Pro'),/15 MiB/);
  const chunk = new Uint8Array(1024*1024);
  let pulled = 0, cancelled = false;
  t.mock.method(globalThis,'fetch',async()=>new Response(new ReadableStream({
    pull(c){ pulled++; c.enqueue(chunk); },cancel(){cancelled=true;}
  })));
  await assert.rejects(downloadCSV('https://files.example'),/15 MiB/);
  assert.ok(cancelled && pulled<=17);
});

test('Bot worker limits data records, respects multiline fields, Free tier and interruptible deadline',async()=>{
  const csv = 'Email,Note\n' + 'a@team.example,"line 1\nline 2"\n'.repeat(100001);
  await assert.rejects(auditCSV(csv,'Agency'),/100,000/);
  await assert.rejects(auditCSV(csv,'Free'),/100 rows/);
  await assert.rejects(auditCSV(csv,'Pro','',performance.now()+5),/10 seconds/);
  const result = await auditCSV('Email\n'+'invalid\n'.repeat(100000),'Pro');
  assert.match(result.summary,/Excluded 100000/);
  assert.equal(result.files.length,0);
});
