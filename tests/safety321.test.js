import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Resolver } from 'node:dns/promises';
import { randomBytes } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import * as Audit from '../core/auditorEngine.js';
import { platforms, buildExport } from '../core/platformAdapter.js';
import { auditCSV } from '../netlify/lib/bot-engine.js';
import { handler as telegram } from '../netlify/functions/telegram.js';
import { handler as web } from '../netlify/functions/web-access.js';

const { run, detect, CSV, campaignSuppression } = Audit;
const fields = ['Email','First Name','Company','Email Status'];
const lead = (i,status='valid') => ['user'+i+'@co'+i+'.example','Lea','Team '+i,status];
const headers = [...fields,'Unsubscribed from all email','HasOptedOfEmail','Email 2','Email 2 Status',
  'ZeroBounce Status','LinkedIn URL','Last Name'];
const input = [
  ['valid','false','0','','','valid'],
  ['valid','TRUE','','','',''],
  ['valid','','TRUE','','',''],
  ['','','','other@verified.example','valid',''],
  ['valid','','','','','do_not_mail - role_based'],
  ['valid','','','','','spamtrap'],
].map(([status,...rest],i)=>[...lead(i,status),...rest,'https://www.linkedin.com/in/test'+i,'Price']);
const checked = (data=input,h=headers,stop=[],strictVerification=true) =>
  run(data,detect(h),{strictVerification,cap:0},campaignSuppression(stop));

test('Opt-outs veto positives and survive ignored status mappings, including CRM spelling variants',()=>{
  for (const name of ['Unsubscribed from all email','Unsubscribed from all emails','HasOptedOfEmail',
    'HasOptedOutOfEmail','Is Role-Based','Do_Not_Mail','Opted out at']) {
    const mapping = detect([...fields,name]);
    mapping.verification = -1;
    const rows = run(['TRUE','1','Yes','on','FALSE','0',''].map((v,i)=>[...lead(i),v]),
      mapping,{strictVerification:true},campaignSuppression());
    assert.deepEqual(rows.map(r=>r.status),[...Array(4).fill('Excluded'),...Array(3).fill('Ready')],name);
  }
  for(const name of ['Email Status','ZeroBounce Sub-Status','Review_Reason','Mailbox_Type','Lead Status','Email Type']){
    for(const text of ['role-based','do_not_mail','do_not_mail - role_based','valid / role based']){
      assert.equal(checked([[...lead(1),text]],[...fields,name])[0].status,'Excluded',name+' '+text);
    }
  }
});

test('Only mailbox-specific evidence can validate the mapped address',()=>{
  for (const slot of ['Email 2 Status','Email Status 2','Secondary Email Status','Work Email 2 Verification Status',
    'Email Address 2 Status','Email Status (Secondary)']) {
    const map = detect([...fields,'Email 2',slot]);
    const records = [[...lead(1,''),'lea@second.example','verified']];
    for (const strictVerification of [false,true]) {
      map.email=0;
      map.verification=5;
      assert.equal(run(records,map,{strictVerification},campaignSuppression())[0].status,'Manual Review',slot);
      map.email=4;
      assert.equal(run(records,map,{strictVerification},campaignSuppression())[0].status,'Ready',slot);
    }
  }
  assert.equal(checked([[...lead(1,''),'valid']],[...fields,'Lead Status'])[0].status,'Manual Review');
});

test('A mixed import yields one campaign contact on every platform and no excluded contacts in other exports',()=>{
  const rows = checked();
  assert.deepEqual(rows.map(r=>r.status),['Ready','Excluded','Excluded','Manual Review','Excluded','Excluded']);
  for (const platform of Object.keys(platforms)) {
    const file = buildExport(rows,'instantly',false,platform);
    assert.deepEqual(file.data,buildExport([rows[0]],'instantly',false,platform).data,platform);
    assert.equal(file.data.length,1,platform);
    assert.equal(Audit.checkedCSV(CSV,file).rows,1);
  }
  for(const kind of ['review','clay','quarantine']){
    assert.deepEqual(buildExport(rows,kind,true),buildExport([rows[0],rows[3]],kind,true));
  }
});

test('Review, quarantine and Clay reject a new suppression and relabeled exclusions',()=>{
  const rows = checked([[...lead(0,'catch_all'),'blocked.example'],[...lead(1,'role-based'),'other.example']],[...fields,'Website']);
  const stop = campaignSuppression(['blocked.example']);
  Object.assign(rows[1],{status:'Manual Review',quarantine:true,code:''});
  for (const kind of ['review','quarantine','clay']) {
    assert.equal(buildExport(rows,kind,true,'instantly','',stop).data.length,0);
    assert.equal(buildExport(rows,kind,true).data.length,1);
  }
});

test('Transitive opt-outs across email, contact ID and LinkedIn, 48 ordered export checks',()=>{
  const orders = [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]];
  for(const [a,b] of [[0,4],[0,5],[5,4],[4,0]]){
    const chain = [0,1,2].map(i=>[...lead(i,i===0?'unsubscribed':'valid'),'id-'+i,'linkedin.com/in/person'+i]);
    chain[1][a]=chain[0][a];
    chain[2][b]=chain[1][b];
    for(const order of orders) {
      const rows = checked(order.map(i=>chain[i]),[...fields,'Contact ID','LinkedIn URL']);
      assert(rows.every(row=>row.status==='Excluded'));
      for(const platform of ['instantly','smartlead']) assert.equal(buildExport(rows,'instantly',false,platform).data.length,0);
    }
  }
});

test('Merge, explicit replacement and invalid list edits are atomic',()=>{
  const saved = Audit.blocklistEntries('TEAM.EXAMPLE\nlea@co.example');
  const incoming = Audit.readSuppression('Domain\nteam.example\nnext.example','list.csv');
  assert.deepEqual(Audit.mergeBlocklist(saved,incoming),['team.example','lea@co.example','next.example']);
  assert.deepEqual(Audit.mergeBlocklist(saved,incoming,true),incoming);
  assert.throws(()=>Audit.blocklistEntries('ok.example\nnot an address\nbad@@address'),/2, 3/);
  assert.throws(()=>Audit.readSuppression('ok.example\nbad@@address','bad.txt'),/2/);
  assert.deepEqual(saved,['team.example','lea@co.example']);
});

test('Suppressed website survives changing the mapping and a late domain veto at export',()=>{
  const map = detect([...fields,'Website','Other']);
  const stop = campaignSuppression(['blocked.example']);
  const data = [[...lead(0),'https://www.blocked.example/about','allowed.example']];
  for (const website of [4,5,-1]) {
    map.website=website;
    const rows=run(data,map,{},stop);
    assert.equal(rows[0].code,'suppression');
    const before=run(data,map,{},campaignSuppression());
    assert.equal(buildExport(before,'instantly',false,'smartlead','',stop).data.length,0);
  }
});

test('Both old and new baselines surface consent loss for an unchanged mailbox',()=>{
  const qa = runInNewContext(readFileSync('qa.js','utf8')+'\nLaunchQA',{Audit,URL});
  const baseline = qa.snapshot(checked([lead(0)],fields),campaignSuppression());
  for(const length of [5,4]) {
    baseline.approved[0].length=length;
    assert.equal(qa.compare(baseline,[lead(0)],detect(fields))[0].issues.length,0);
    assert.match(qa.compare(baseline,[lead(0,'unsubscribed')],detect(fields))[0].issues.join(),/Verification status changed.*unsubscribed/);
    const flag = qa.compare(baseline,[[...lead(0),'TRUE']],detect([...fields,'HasOptedOfEmail']));
    assert.match(flag[0].issues.join(),/Verification status changed.*Excluded/);
  }
});

test('Shared Telegram and Slack CSV worker sends only the validated control in both files',async t=>{
  t.mock.method(Resolver.prototype,'resolveMx',async()=>[{priority:1,exchange:'aspmx.l.google.com'}]);
  const {files}=await auditCSV(CSV.unparse([headers,...input]),'Free');
  assert.equal(files.length,2);
  for (const file of files) assert.deepEqual(CSV.parse(file.bytes.toString()).data.slice(1).map(row=>row[0]),[lead(0)[0]]);
});

function env(t,values) {
  for (const [key,value] of Object.entries(values)) {
    const old = process.env[key];
    t.after(()=>{ if(old===undefined) delete process.env[key]; else process.env[key]=old; });
    process.env[key]=value;
  }
}
test('Telegram rejects bad configuration and forwards only explicit private orders',async t=>{
  env(t,{TELEGRAM_BOT_TOKEN:'test',TELEGRAM_WEBHOOK_SECRET:'fixture',ADMIN_CHAT_ID:'91',CYBERLEAD_PRO_KEYS:'',CYBERLEAD_AGENCY_KEYS:''});
  const sent=[];
  t.mock.method(globalThis,'fetch',async(_,opts)=>{sent.push(JSON.parse(opts.body));return Response.json({ok:true});});
  const request = (text,secret='fixture',type='private')=>telegram({httpMethod:'POST',
    headers:{'X-Telegram-Bot-Api-Secret-Token':secret},
    body:JSON.stringify({update_id:1,message:{text,chat:{id:5,type},from:{id:5}}})});
  for(const key of ['TELEGRAM_WEBHOOK_SECRET','ADMIN_CHAT_ID','TELEGRAM_BOT_TOKEN']) {
    const original=process.env[key];
    delete process.env[key];
    assert.equal((await request('/order ask')).statusCode,503);
    process.env[key]=original;
  }
  for(const secret of ['','wrong']) assert.equal((await request('/order ask',secret)).statusCode,403);
  assert.equal(sent.length,0);
  for (const text of ['@private can you help with this?', 'A private draft over twenty characters', '/order','/order CL-PRO-TEST']) {
    assert.equal((await request(text)).statusCode,200);
  }
  await request('/order private','fixture','group');
  assert(!sent.some(m=>String(m.chat_id)==='91'));
  await request('/order Help <please>');
  const forwarded=sent.filter(m=>String(m.chat_id)==='91');
  assert.equal(forwarded.length,1);
  assert.match(forwarded[0].text,/Help &lt;please&gt;/);
});

test('Web activation defaults to Starter and accepts only configured keys without lead payloads',async t=>{
  env(t,{CYBERLEAD_WEB_PRO_KEYS:''});
  const key='CL-PRO-'+randomBytes(24).toString('hex');
  const request=(data)=>web({httpMethod:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(data)});
  assert.equal((await request({key})).statusCode,503);
  process.env.CYBERLEAD_WEB_PRO_KEYS=key;
  assert.equal((await request({key,leads:[]})).statusCode,400);
  assert.equal((await request({key:key+'X'})).statusCode,403);
  const result=await request({key});
  assert.equal(result.statusCode,200);
  assert.deepEqual(JSON.parse(result.body),{pro:true});
  assert.equal(result.headers['Cache-Control'],'no-store');
});

test('Production home is indexable and the new access endpoint is routed',()=>{
  const config=readFileSync('netlify.toml','utf8');
  assert.doesNotMatch(readFileSync('index.html','utf8'),/noindex/i);
  assert.doesNotMatch(config,/noindex/i);
  assert.match(config,/from = "\/api\/web-access"\s+to = "\/\.netlify\/functions\/web-access"/);
});
