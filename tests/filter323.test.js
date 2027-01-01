import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Resolver } from 'node:dns/promises';
import { runInNewContext } from 'node:vm';
import * as Audit from '../core/auditorEngine.js';
import { platforms, buildExport } from '../core/platformAdapter.js';
import { auditCSV } from '../netlify/lib/bot-engine.js';

const base = {Email:'lea@acme.example','First Name':'Lea',Company:'Acme','Email Status':'valid'};
function audit(extra={}, list=[], change) {
  const lead = {...base,...extra}, headers = Object.keys(lead);
  const map = Audit.detect(headers);
  change?.(map,headers);
  return Audit.run([Object.values(lead)],map,{strictVerification:true,cap:0},Audit.campaignSuppression(list))[0];
}
function expect(extra, status, list) {
  const row = audit(extra,list);
  const label = JSON.stringify(extra)+' '+(list ?? '');
  assert.equal(row.status,status,label);
  for (const platform of Object.keys(platforms)) if (!['heyreach','expandi'].includes(platform)) {
    assert.equal(buildExport([row],'instantly',false,platform).data.length,Number(status==='Ready'),label+platform);
  }
  return row;
}

test('3.2.3 · CRM opt-out headers exclude true values and accept negative or empty ones',()=>{
  for (const name of ['Has Opted Out','Global Unsubscribe','Globally Unsubscribed','Marketing Opt Out','Email Marketing Opt Out',
    'Opt-Out Status','Unsubscribe Status','Unsubscribed On','Unsubscribe Time','Unsubscribed from Marketing','Opted Out Email','Отписался','Дата отписки']) {
    for (const value of ['TRUE','1','да','2026-12-01']) assert(expect({[name]:value},'Excluded').consentBlocked);
    for (const value of ['FALSE','0','нет','','-','N/A','Not unsubscribed']) expect({[name]:value},'Ready');
  }
  expect({'Unsubscribe Status':'subscribed'},'Ready');
  expect({'Unsubscribe Status':'unknown'},'Manual Review');
});

test('3.2.3 · Withdrawn opt-in fields exclude and CRM stages veto without holding ordinary values',()=>{
  for (const name of ['Subscribed','Email Opt In','Opted In','Marketing Consent','Email Consent','GDPR Consent']) {
    for (const value of ['FALSE','no','нет','withdrawn']) assert(expect({[name]:value},'Excluded').consentBlocked);
    for (const value of ['TRUE','yes','да','']) expect({[name]:value},name==='Subscribed'?'Manual Review':'Ready');
    expect({[name]:'pending'},'Manual Review');
  }
  for (const name of ['Contact Status','Email Marketing Status','Marketing Status','Stage','Contact Stage']) {
    for (const value of ['Unsubscribed','Do Not Contact','Opted out']) assert(expect({[name]:value},'Excluded').consentBlocked);
    for (const value of ['New','Active','Customer','Not unsubscribed','']) expect({[name]:value},name.endsWith('Status') && value!=='Active'?'Manual Review':'Ready');
    // A CRM stage is never evidence that the mailbox was verified.
    expect({'Email Status':'',[name]:'verified'},'Manual Review');
  }
});

test('3.2.3 · Links and phone preferences are not email opt-outs',()=>{
  for (const [name,value] of [['Unsubscribe URL','https://acme.example/u'],['Unsubscribe Link','https://acme.example/u'],
    ['Opted Out of SMS','TRUE'],['Do Not Call','TRUE'],['Opt In Date','2026-01-01']]) expect({[name]:value},'Ready');
});

test('3.2.3 · A new opt-out header still follows a linked contact and an ignored mapping',()=>{
  const headers = [...Object.keys(base),'Contact ID','Has Opted Out'];
  const rows = Audit.run([['lea@acme.example','Lea','Acme','valid','7','TRUE'],['lea@other.example','Lea','Other','valid','7','']],
    {...Audit.detect(headers),id:-1,verification:-1},{strictVerification:true,cap:0},Audit.campaignSuppression());
  assert.deepEqual(rows.map(r=>r.status),['Excluded','Excluded']);
});

test('3.2.3 · Blocked domains cover subdomains but not parents or lookalikes',()=>{
  const list = ['acme.example'];
  for (const extra of [{},{Email:'lea@mail.acme.example'},{Email:'lea@a.b.acme.example'},
    {Email:'lea@x.example',Website:'https://eu.acme.example/about'}]) {
    assert.equal(expect(extra,'Excluded',list).code,'suppression');
  }
  for (const Email of ['lea@notacme.example','lea@acme.example.org','lea@acme-mail.example']) expect({Email},'Ready',list);
  expect({},'Ready',['mail.acme.example']);
  assert.equal(expect({Email:'lea@sub.yopmail.com'},'Excluded').code,'guard');
});

test('3.2.3 · Alternate addresses match the blocklist, including one added just before export',()=>{
  for (const name of ['Email 2','Secondary Email','Alternate Email','Other Email']) {
    const extra = {[name]:' First@old.example; OLD@mail.old.example '};
    for (const list of [['old@mail.old.example'],['old.example']]) {
      assert.equal(expect(extra,'Excluded',list).code,'suppression');
      const row = expect(extra,'Ready');
      for (const kind of ['instantly','clay']) {
        assert.equal(buildExport([row],kind,true,'instantly','',Audit.campaignSuppression(list)).data.length,0);
      }
    }
    expect(extra,'Ready',['someone@old.example']);
  }
  // A provider-wide rule is not a statement about a person's spare mailbox.
  expect({'Email 2':'lea@gmail.com'},'Ready',['gmail.com']);
  expect({'Email 2':'lea@yopmail.com'},'Ready');
  expect({'Email 2':'lea@gmail.com'},'Excluded',['lea@gmail.com']);
});

test('3.2.3 · Baseline comparison reports subdomain and alternate matches',()=>{
  const qa = runInNewContext(readFileSync('qa.js','utf8')+'\nLaunchQA',{Audit,URL});
  const baseline = qa.snapshot([],Audit.campaignSuppression(['acme.example','old@old.example']));
  for (const extra of [{Email:'lea@mail.acme.example'},{Email:'lea@x.example','Email 2':'old@old.example'}]) {
    const lead = {...base,...extra};
    assert.match(qa.compare(baseline,[Object.values(lead)],Audit.detect(Object.keys(lead)))[0].issues.join(),/Previously blocked/);
  }
});

test('3.2.3 · Catch-all headers and unclear values never reach a campaign',()=>{
  for (const name of ['Catch-All','Catch-All Status','Domain Catch All Status','Email Catch-All Status','Primary Email Catch-all Status','Accepts All','MX Catch All']) {
    for (const value of ['TRUE','catch_all','Catch-all','likely','detected','confirmed','да','yes (domain)']) {
      const row = expect({[name]:value},'Manual Review');
      assert(row.catchAll && row.quarantine,name+value);
    }
    for (const value of ['unknown','risky','unverifiable','100%']) {
      assert.match(expect({[name]:value},'Manual Review').reasons.join(),/Unconfirmed catch-all/);
    }
    for (const value of ['FALSE','no','нет','0','','N/A','Not Catch-all','valid']) expect({[name]:value},'Ready');
  }
  const custom = audit({Custom:'unknown'},[],(map,headers)=>Audit.setMapping(map,'catchAll',headers.indexOf('Custom')));
  assert.equal(custom.status,'Manual Review');
  // The status of the spare mailbox says nothing about the selected one.
  expect({'Email 2':'lea@home.example','Secondary Email Catch-all Status':'Catch-all'},'Ready');
});

test('3.2.3 · Bots stop on an invalid suppression entry, warn privately and resume after correction',async t=>{
  const old = process.env.CYBERLEAD_BOT_SUPPRESSION;
  t.after(()=>{ if (old===undefined) delete process.env.CYBERLEAD_BOT_SUPPRESSION; else process.env.CYBERLEAD_BOT_SUPPRESSION=old; });
  t.mock.method(Resolver.prototype,'resolveMx',async()=>[{priority:1,exchange:'aspmx.l.google.com'}]);
  const log = t.mock.method(console,'error',()=>{});
  const lead = n => ['lea@co'+n+'.example','Lea','Team '+n,'valid',''];
  const rows = [lead(0),lead(1),lead(2),lead(3)];
  rows[1][0] = 'lea@mail.co1.example';
  rows[3][4] = 'spare@old.example';
  const csv = Audit.CSV.unparse([[...Object.keys(base),'Email 2'],...rows]);
  const sent = result => result.files.map(file=>Audit.CSV.parse(file.bytes.toString()).data.slice(1).map(row=>row[0]));

  process.env.CYBERLEAD_BOT_SUPPRESSION='co1.example, private@@typo; lea@co2.example\nspare@old.example';
  const result = await auditCSV(csv,'Free');
  assert.deepEqual(sent(result),[]);
  assert.match(result.summary,/No audit or export/);
  assert.equal(log.mock.callCount(),1);
  assert.match(log.mock.calls[0].arguments[0],/positions 2$/);
  assert.doesNotMatch(result.summary+log.mock.calls[0].arguments[0],/typo/);

  process.env.CYBERLEAD_BOT_SUPPRESSION='@@@';
  assert.deepEqual(sent(await auditCSV(csv,'Free')),[]);
  process.env.CYBERLEAD_BOT_SUPPRESSION='co1.example, lea@co2.example\nspare@old.example';
  assert.deepEqual(sent(await auditCSV(csv,'Free')),[['lea@co0.example'],['lea@co0.example']]);
  process.env.CYBERLEAD_BOT_SUPPRESSION='co1.example';
  assert.doesNotMatch((await auditCSV(csv,'Free')).summary,/invalid entries/);
  assert.equal(log.mock.callCount(),2);
});
