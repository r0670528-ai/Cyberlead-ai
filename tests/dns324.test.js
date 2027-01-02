import test from 'node:test';
import assert from 'node:assert/strict';
import { Resolver } from 'node:dns/promises';
import * as Audit from '../core/auditorEngine.js';
import { platforms, buildExport } from '../core/platformAdapter.js';
import { execute } from '../netlify/lib/bot-engine.js';

const goodSPF = 'v=spf1 include:_spf.yandex.net ~all', goodDMARC = 'v=DMARC1; p=reject';
const check = (spf, dmarc=goodDMARC) => Audit.auditDomain('co.example',{lookup:async(name,type)=>(
  {status:'ok',records:[type==='MX'?'10 mx.example':'"'+(name.startsWith('_dmarc.')?dmarc:name==='co.example'?spf:'v=spf1 ip4:192.0.2.1 -all')+'"']})});

test('3.2.4 · Malformed SPF terms never pass and name the exact problem',async()=>{
  for (const [terms,issue] of [
    ['include:_spf. yandex.net ~all',/Remove the space in "include:_spf\. yandex\.net"/],
    ['include: _spf.google.com -all',/Remove the space in "include: _spf\.google\.com"/],
    ['redirect= _spf.google.com ~all',/Remove the space/],
    ['include:_spf. ~all',/Invalid SPF term "include:_spf\."/], ['include ~all',/"include"/],
    ['include:a..example ~all',/a\.\.example/], ['yandex.net ~all',/"yandex\.net"/], ['inclde:_spf.google.com ~all',/inclde/],
    ['ip4:300.1.1.1 ~all',/ip4/], ['ip4:192.0.2.0/33 ~all',/ip4/], ['ip6:zz::1 ~all',/ip6/], ['a/99 ~all',/a\/99/],
    ['include:_spf.google.com, ~all',/google\.com,/], ['mx all:x -all',/all:x/],
  ]) {
    const {spf,verdict} = await check('v=spf1 '+terms);
    assert.equal(spf.status,'warning',terms);
    assert.match(spf.issue,issue);
    assert.equal(verdict,'warning');
  }
});

test('3.2.4 · Valid SPF syntax still passes',async()=>{
  for (const terms of ['include:_spf.yandex.net ~all','  include:_spf.google.com   -all','a mx ptr -all',
    'a:mail.co.example/24 mx/24//64 a//64 -all','ip4:192.0.2.0/24 ip4:192.0.2.1 ip6:2001:db8::/32 ip6:::1 -all',
    '+a ?mx INCLUDE:SPF.Example.COM. ~ALL','exists:%{i}._spf.%{d2} -all','include:spf.example ~all',
    'mx exp=explain.co.example x-note=anything -all']) {
    const {spf,verdict} = await check('v=spf1 '+terms);
    assert.deepEqual([spf.status,spf.issue,verdict],['ok',undefined,'ok'],terms);
  }
});

test('3.2.4 · DMARC report address typos need review without hiding the policy',async()=>{
  for (const uri of ['maito:info@co.example','mail:info@co.example','info@co.example','mailto: info@co.example','mailto:info','mailto:info@co',
    'mailto:ok@co.example,maito:x@co.example','https://co.example/r','']) for (const tag of ['rua','ruf']) {
    const {dmarc,verdict} = await check(goodSPF,goodDMARC+'; '+tag+'='+uri);
    assert.equal(dmarc.status,'warning',uri);
    assert.match(dmarc.issue,new RegExp('Invalid '+tag+' address'));
    assert.deepEqual([dmarc.policy,dmarc.strict,verdict],['reject',true,'warning']);
  }
  for (const uri of ['mailto:info@co.example','MAILTO:a+b@r.co.example!10m, mailto:b@co.example']) {
    assert.equal((await check(goodSPF,goodDMARC+'; rua = '+uri+'; ruf='+uri+';')).verdict,'ok',uri);
  }
});

test('3.2.4 · The bot DNS report explains both problems',async t=>{
  t.mock.method(Resolver.prototype,'resolveMx',async()=>[{priority:1,exchange:'mx.yandex.net'}]);
  t.mock.method(Resolver.prototype,'resolveTxt',async name=>[[name.startsWith('_dmarc.')?goodDMARC+'; rua=maito:x@co.example':
    name.includes('_domainkey')?'v=DKIM1; p=abcd':'v=spf1 include:_spf. yandex.net ~all']]);
  const text = await execute({name:'dns',arg:'co.example'});
  assert.match(text,/⚠️ SPF .*Remove the space/);
  assert.match(text,/⚠️ DMARC .*Invalid rua address "maito:x@co\.example"/);
  assert.match(text,/Review DNS before launch/);
});

const now = Date.parse('2026-12-27T12:00:00Z');
function expect(extra,status) {
  const lead = {Email:'lea@acme.example','First Name':'Lea',Company:'Acme','Email Status':'valid',...extra};
  const row = Audit.run([Object.values(lead)],Audit.detect(Object.keys(lead)),{strictVerification:true,cap:0,now},Audit.campaignSuppression())[0];
  const label = JSON.stringify(extra);
  assert.equal(row.status,status,label+row.reasons);
  for (const platform of Object.keys(platforms)) if (!['heyreach','expandi'].includes(platform)) {
    assert.equal(buildExport([row],'instantly',false,platform).data.length,Number(status==='Ready'),label+platform);
  }
  return row;
}

test('3.2.4 · DNC, Unsub and permission columns exclude opt-outs only',()=>{
  for (const name of ['DNC Status','DNC List','Unsub','Unsub Status','Email Unsub','Не писать']) {
    for (const value of ['TRUE','yes','да','DNC','2026-01-01']) assert(expect({[name]:value},'Excluded').consentBlocked);
    for (const value of ['FALSE','no','нет','','N/A','Not on DNC','Clear']) expect({[name]:value},'Ready');
  }
  for (const name of ['Email Permission','Marketing Permission','Can Email','Allow Email','Email Allowed','OK to Email','Can Contact']) {
    for (const value of ['No','FALSE','0','N','нет','Denied','withdrawn','Unsubscribed']) assert(expect({[name]:value},'Excluded').consentBlocked);
    for (const value of ['Yes','TRUE','1','Y','да','Granted','']) expect({[name]:value},'Ready');
    expect({[name]:'pending'},'Manual Review');
  }
  expect({Complained:'TRUE'},'Excluded');
  expect({Complained:'FALSE'},'Ready');
  for (const [name,value] of [['Unsub Link','https://acme.example/u'],['Permission Level','admin'],['Permission','No']]) expect({[name]:value},'Ready');
});

test('3.2.4 · Tags and reply outcomes veto without holding ordinary labels',()=>{
  for (const name of ['Tags','Contact Tags','Labels','List Name','Reply Status','Last Reply Status','Reply Category','Lifecycle Stage']) {
    for (const value of ['Unsubscribed','VIP; do not contact','["SaaS","opted-out"]','Replied - unsubscribed','DNC','2026 DNC list','Unsub','Remove me','Отписался','не писать']) {
      assert(expect({[name]:value},'Excluded').consentBlocked,name+value);
    }
    for (const value of ['Spam complaint','Bounced']) expect({[name]:value},'Excluded');
    for (const value of ['','VIP; SaaS','Interested','Not interested','No reply','Replied','Customer','Not unsubscribed','не отписался','Subscribed','Unknown','Remote-first']) {
      expect({[name]:value},name.endsWith('Status') && value!=='Subscribed'?'Manual Review':'Ready');
    }
    expect({'Email Status':'',[name]:'verified'},'Manual Review');
  }
  // The veto follows a linked record.
  const headers = ['Email','First Name','Company','Email Status','Contact ID','Tags'];
  const rows = Audit.run([['a@acme.example','Lea','Acme','valid','7','unsubscribed'],['b@other.example','Lea','Other','valid','7','']],
    Audit.detect(headers),{strictVerification:true,cap:0,now},Audit.campaignSuppression());
  assert.deepEqual(rows.map(r=>r.status),['Excluded','Excluded']);
});

test('3.2.4 · Catch All Email is held',()=>{
  for (const name of ['Catch All Email','Catch-All Email','Accept All Email','Catch All Email Status','Is Catch All Email']) {
    const row = expect({[name]:'yes'},'Manual Review');
    assert(row.catchAll && row.quarantine);
    expect({[name]:'unknown'},'Manual Review');
    for (const value of ['no','FALSE','']) expect({[name]:value},'Ready');
  }
});

test('3.2.4 · Future verification dates are invalid, without a future-date allowance',()=>{
  for (const value of ['2026-12-28','2099-01-01','2027-01-15','2026-12-29','12/30/2026','2026-12-28T12:00:01Z']) {
    assert(expect({'Last Verified':value},'Manual Review').invalidDate,value);
    assert(expect({'Last Verified':'2026-12-01','Email Verified At':value},'Manual Review').invalidDate,value);
  }
  for (const value of ['2026-12-27','2026-12-01','12/01/2026','']) expect({'Last Verified':value},'Ready');
});
