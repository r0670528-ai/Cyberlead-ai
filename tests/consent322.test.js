import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { Resolver } from 'node:dns/promises';
import * as Audit from '../core/auditorEngine.js';
import { platforms, buildExport } from '../core/platformAdapter.js';
import { auditCSV } from '../netlify/lib/bot-engine.js';
import { headers, lead, cases, control, table } from './consentCases.js';

const qa = runInNewContext(readFileSync('qa.js','utf8')+'\nLaunchQA',{Audit,URL});
const stop = Audit.campaignSuppression();
const audit = (data, map=Audit.detect(headers), strictVerification=true) =>
  Audit.run(data,map,{strictVerification,cap:0,now:Date.UTC(2026,11,15)},stop);
const statuses = rows => rows.map(row=>row.status);

for (const item of cases) {
  test('3.2.2 · '+item.name+' · mapping, order, Baseline and all campaign adapters',()=>{
    const review = Boolean(item.catchAll || item.invalidDate);
    const expected = review ? 'Manual Review' : 'Excluded';
    for (const strict of [true,false]) for (const reverse of [true,false]) {
      const map = Audit.detect(headers);
      for (const key of ['verification','verifiedAt','domainStatus','catchAll',item.ignore].filter(Boolean)) map[key] = -1;
      const records = reverse ? [...item.rows].reverse() : item.rows;
      const [good,...held] = audit([control,...records],map,strict);
      assert.equal(good.status,'Ready');
      assert.deepEqual(statuses(held),records.map(()=>expected));
      if (item.catchAll) assert(held.every(row=>row.catchAll && row.quarantine && !row.verified));
      if (item.invalidDate) assert.match(held[0].reasons.join(),/Invalid verification date/);
      for (const platform of Object.keys(platforms)) {
        const exportRows = rows => buildExport(rows,'instantly',false,platform,'',stop).data;
        assert.deepEqual(exportRows([good,...held]),exportRows([good]),platform);
        assert.equal(exportRows(held).length,0);
        const relabeled = held.map(row=>({...row,status:'Ready',code:'',reasons:[]}));
        assert.equal(exportRows(relabeled).length,0,'pre-export guard '+platform);
      }
      const clay = buildExport(held,'clay',true).data;
      assert(clay.every(row=>!row[0] && !row[1] && !row[2] && row.at(-1)==='Company'));
      if (!review) assert.equal(clay.length,0);
      assert.equal(buildExport(held,'review',false).data.length,review ? 1 : 0);
      assert.equal(buildExport(held,'quarantine',false).data.length,review ? 1 : 0);
    }
    const original = item.rows.at(-1).slice(0,7);
    const approved = qa.snapshot(audit([original],Audit.detect(headers.slice(0,7))),stop);
    const map = Audit.detect(headers);
    if (item.ignore) map[item.ignore] = -1;
    const diff = qa.compare(approved,item.rows,map);
    assert.match(diff[item.rows.length-1].issues.join(),/Ready → (Excluded|Manual Review)/);
  });
}

test('Consent flags are independent of mailbox verification and true vetoes win',()=>{
  for (const [name,text,expected] of [
    ['Opted Out of Email','false','Ready'],['Unsubscribe Reason','none','Ready'],
    ['Unsubscribe Reason','Too many emails','Excluded'],['Email Subscription Status','subscribed','Ready'],
    ['Unsubscribe Reason','Отписался','Excluded'],['Email Subscription Status','未確認','Manual Review'],
    ['Email Subscription Status','Opted Out','Excluded'],['Email Subscription Status','pending','Manual Review'],
    ['Email Domain Catch-All','No','Ready'],['Domain Status','not catch-all','Manual Review'],
    ['ZeroBounce Status','valid - catch_all - do_not_mail','Excluded'],
  ]) assert.equal(audit([lead(1,{[name]:text})])[0].status,expected,name+'='+text);
  const map = Audit.detect(headers);
  map.verification = headers.indexOf('Email Subscription Status');
  for (const value of ['subscribed','valid']) {
    assert.equal(audit([lead(1,{'Email Status':'','Email Subscription Status':value})],map)[0].status,'Manual Review');
  }
});

test('Original, manually mapped and duplicated identifiers survive remapping without joining placeholders',()=>{
  for (const [field,key,value] of [['Contact ID','id','shared'],['LinkedIn URL','linkedin','linkedin.com/in/shared']]) {
    const rows = [lead(1,{'Email Subscription Status':'unsubscribed'}),lead(2)];
    const data = rows.map(r=>[...r,value]);
    const map = Audit.detect([...headers,field]);
    assert.deepEqual(statuses(audit(data,map)),['Excluded','Excluded']);
    const manual = Audit.detect([...headers,'Custom']);
    Audit.setMapping(manual,key,headers.length);
    for (const to of [-1,headers.indexOf(field)]) {
      Audit.setMapping(manual,key,to);
      assert.deepEqual(statuses(audit(data,manual)),['Excluded','Excluded']);
    }
    for (const placeholder of ['','N/A','unknown',key==='id' ? '-' : 'linkedin.com/company/one']) {
      assert.deepEqual(statuses(audit(rows.map(r=>[...r,placeholder]),map)),['Excluded','Ready']);
    }
  }
});

test('Alternate mailbox veto is address-specific, independent of order and never joins unrelated people',()=>{
  for (const field of ['Email 2','Secondary Email','Email Address 2','Work Email 2','Alternate Email']) {
    const h = [...headers.slice(0,-1),field];
    const records = [lead(1,{'Email 2':lead(2)[0],'Opted Out of Email':'TRUE'}),lead(2),
      lead(3,{'Contact ID':'id-2'}),lead(4,{'Email 2':lead(2)[0]})];
    const rows = audit(records,Audit.detect(h));
    assert.deepEqual(statuses(rows),['Excluded','Excluded','Ready','Ready'],field);
    const baseline = qa.snapshot(rows,stop);
    assert.match(qa.compare(baseline,[lead(2)],Audit.detect(h))[0].issues.join(),/Previously blocked/);
    const technical = lead(1,{'Email Status':'invalid','Email 2':lead(2)[0]});
    assert.deepEqual(statuses(audit([technical,lead(2)],Audit.detect(h))),['Excluded','Ready']);
  }
});

test('Invalid and stale verification dates cannot hide behind duplicate dates or duplicate addresses',()=>{
  const map = Audit.detect([...headers,'Last Verified']);
  for (const value of ['','2026-12-01','2026-12-01T22:17:18+01:00','12/01/2026']) {
    assert.equal(audit([[...control,value]],map)[0].status,'Ready',value);
  }
  for (const value of ['not a date','2026-02-30','12','2000-01-01']) {
    const rows = audit([[...control,value],[...control,'2026-12-01']],map);
    assert.deepEqual(statuses(rows),['Manual Review','Excluded'],value);
    assert.equal(buildExport(rows,'instantly',false).data.length,0);
  }
});

test('Catch-all applies across the email domain and takes precedence over valid verification',()=>{
  for (const text of ['valid - catch_all','valid (accept-all)','verified / catch all domain']) {
    const rows = audit([lead(1,{'ZeroBounce Status':text}),lead(2,{Email:'second@co1.example'})]);
    assert(rows.every(row=>row.status==='Manual Review' && row.quarantine && !row.verified));
    assert.equal(buildExport(rows,'quarantine',false).data.length,2);
  }
});

test('Telegram and Slack worker checks MX only for the control and exports only it to both campaigns',async t=>{
  const calls = [];
  t.mock.method(Resolver.prototype,'resolveMx',async domain=>{
    calls.push(domain);
    return [{priority:1,exchange:'aspmx.l.google.com'}];
  });
  const result = await auditCSV(Audit.CSV.unparse(table),'Free');
  assert.match(result.summary,/Ready 1 \| Review 4 \| Excluded 9/);
  assert.deepEqual(calls,['co0.example']);
  assert.equal(result.files.length,2);
  for (const file of result.files) {
    const parsed = Audit.CSV.parse(file.bytes.toString());
    assert.deepEqual(parsed.data.slice(1).map(row=>row[0]),[control[0]]);
  }
});
