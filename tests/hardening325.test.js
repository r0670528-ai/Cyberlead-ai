import { createHmac, randomBytes } from 'node:crypto';
import { handler as web } from '../netlify/functions/web-access.js';
import { handler as slack } from '../netlify/functions/slack.js';
import { handler as slackFile } from '../netlify/functions/slack-files-background.js';
import { handler as telegram } from '../netlify/functions/telegram.js';
import { handler as clay } from '../netlify/functions/clay-webhook.js';
import { analyzeCopy } from '../core/spamShield.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { Resolver } from 'node:dns/promises';
import * as Audit from '../core/auditorEngine.js';
import * as Shield from '../core/complianceShield.js';
import * as Router from '../core/platformAdapter.js';
import { auditCSV } from '../netlify/lib/bot-engine.js';
import { contacts, invalidPolicies } from './cases325.js';

const now = Date.parse('2026-12-27T12:00:00Z');
const lead = (n, fields) => ({
  Email:'lea@company'+n+'.example', 'First Name':'Lea', 'Last Name':'Jo', Company:'Team '+n,
  'LinkedIn URL':'https://linkedin.com/in/lea-'+n, 'Email Status':'valid', ...fields,
});
function audit(fields, options={}) {
  const item = lead(1,fields); // Each row has an independent source schema.
  return Audit.run([Object.values(item)],Audit.detect(Object.keys(item)),
    {strictVerification:true,now,...options},Audit.campaignSuppression())[0];
}
function inspect(spf, dmarc, mx='10 mx.company.example') {
  return Audit.auditDomain('company.example',{lookup:async(name,type)=>({
    status:'ok', records:[type==='MX'?mx:name.startsWith('_')?dmarc:spf],
  })});
}

for (const [i,[column,value,expected]] of contacts.entries()) {
  test('3.2.5 CRM '+(i+1)+' · '+column+' = '+value,()=>{
    const row=audit({[column]:value});
    assert.equal(row.status,expected);
    for (const platform of Object.keys(Router.platforms)) {
      assert.equal(Router.buildExport([row],'instantly',false,platform).data.length,Number(expected==='Ready'),platform);
    }
    if (expected==='Excluded') for (const kind of ['clay','review','quarantine']) {
      assert.equal(Router.buildExport([row],kind,true).data.length,0);
    }
  });
}
for (const [spf,dmarc] of invalidPolicies) {
  test('3.2.5 DNS · '+spf+' / '+dmarc,async()=>{
    const check = await inspect(spf,dmarc);
    assert.equal(check.verdict,'warning');
    assert.match(check[spf==='v=spf1 -all'?'dmarc':'spf'].issue,/invalid|duplicate/i);
  });
}

test('Shared bot worker holds all 74 cases to the same allowlist in both files',async t=>{
  assert.equal(contacts.length,74);
  assert.equal(invalidPolicies.length,5);
  t.mock.method(Resolver.prototype,'resolveMx',async()=>[{priority:10,exchange:'mx.company.example'}]);
  const records = contacts.map(([column,value],i)=>lead(i,{[column]:value}));
  const headers = [...new Set(records.flatMap(Object.keys))];
  const table = [headers, ...records.map(item=>headers.map(name=>item[name]??(/subscription|consent status|reply status|contact status/i.test(name)?'subscribed':'')))];
  const result = await auditCSV(Audit.CSV.unparse(table),'Free');
  const expected = records.filter((_,i)=>contacts[i][2]==='Ready').map(x=>x.Email);
  assert.equal(expected.length,12);
  assert.equal(result.files.length,2);
  for (const file of result.files) assert.deepEqual(Audit.CSV.parse(file.bytes.toString()).data.slice(1).map(row=>row[0]),expected);
});

test('Default deny holds unfamiliar and blank status columns with strict mode off and mapping ignored',()=>{
  for (const name of ['Email Status','Domain Status','CRM Status','Reply Status','Marketing Status','Lead Status','Subscriber Status',
    'Validation State','Email Validation Result','Subscription','Apollo Email Status','ZeroBounce Status','Email Consent Status']) {
    for (const value of ['','not sure','valid✓','approved','valid + pending','ok不明']) {
      const row = audit({[name]:value},{strictVerification:false});
      assert.equal(row.status,'Manual Review',name+': '+value);
      const item = lead(1,{[name]:value});
      const map = Audit.detect(Object.keys(item));
      map.verification = -1;
      assert.notEqual(Audit.run([Object.values(item)],map,{strictVerification:false},Audit.campaignSuppression())[0].status,'Ready',name);
    }
  }
  for (const value of ['safe','active','ok','valid','subscribed','verified','deliverable']) {
    assert.equal(audit({'Subscription Status':value.toUpperCase()}).status,'Ready');
  }
  for (const value of ['active','subscribed']) assert.notEqual(audit({'Email Status':value}).status,'Ready');
});

test('Vetoes survive punctuation, casing, Unicode and a preceding negated tag',()=>{
  for (const value of ['UN_SUB','Do=Not-contact','Don’t email','OPT _ OUT','optout','REMOVE','please STOP',
    'Hard_Bounce','In-Valid','block_ed','spam','complaint','black-list','G_D_P_R','Suppr=essed']) {
    for (const name of ['Notes','CRM Tags','Internal Comments','Reply Status','Subscription Status','Email Status']) {
      const row = audit({[name]:'Not unsubscribed; '+value});
      assert.equal(row.status,'Excluded',name+' '+value);
      assert.equal(Shield.mxCandidate(row),false);
    }
  }
});

test('Future, malformed and stale verification or bounce evidence requires quarantine even one millisecond ahead',()=>{
  for (const name of ['Email Verified On','Verification Date','Last Bounce Date','Bounced At','Bounce Timestamp']) {
    for (const stamp of [new Date(now+1).toISOString(),'2026-02-29',new Date(now-181*86400000).toISOString()]) {
      const row=audit({[name]:stamp});
      assert.equal(row.status,'Manual Review',name+' '+stamp);
      assert(row.quarantine);
      assert.equal(Router.buildExport([row],'quarantine').data.length,1);
      assert(Shield.mxCandidate(row));
      row.status='Ready'; row.reasons=[]; row.code=''; row.quarantine=false;
      assert(!Shield.preExportGuard(row));
      for (const platform of Object.keys(Router.platforms)) assert(!Router.eligible(row,platform));
    }
  }
  assert.equal(audit({'Verified At':new Date(now).toISOString()}).status,'Ready');
});

test('Readiness requires actual live MX, clean copy, all rows Ready and no active holds',()=>{
  const text = analyzeCopy('Can we talk about sales?');
  const clean = audit({});
  assert.equal(Shield.readiness([clean],text).score,75);
  const hint = audit({'MX Host':'mx.company.example'});
  assert.equal(Shield.readiness([hint],text).score,75);
  const live = audit({},{mxApplied:true,mx:new Map([['company1.example',Audit.mxResult({status:'ok',records:['5 mx.company.example']})]])});
  assert.equal(Shield.readiness([live],text).score,100);
  assert.equal(Shield.readiness([live],null).score,85);
  assert.equal(Shield.readiness([live],analyzeCopy('Buy now!')).score,85);
  assert.equal(Shield.readiness([{...live,spamRisk:1}],text).score,85);
  assert.equal(Shield.readiness([live],text,true).score,0);
  assert.equal(Shield.readiness([live,audit({'Email Status':'pending'})],text).score,50);
  assert.equal(Shield.readiness([...Array(999).fill(live),clean],text).score,99);
});

test('Starter, demo and Pro enforce original, audited and output counts independently of filtering',()=>{
  for (const [tier,limit] of [['starter',500],['demo',25],['pro',50000]]) {
    for (const kind of ['instantly','clay','review','quarantine']) {
      const allowed = tier!=='starter'||['review','quarantine'].includes(kind);
      assert.equal(Router.webExportAllowed(tier,kind,limit,limit,limit),allowed);
      for (const [input,count,selected] of [[limit+1,limit+1,1],[limit+1,limit,1],[limit,limit,limit+1],[limit,limit-1,1],[0,0,0],[1,1,-1]]) {
        assert(!Router.webExportAllowed(tier,kind,input,count,selected));
      }
    }
  }
  assert(!Router.webExportAllowed('unknown','instantly',1,1));
  assert(!Router.webExportAllowed('pro','unknown',1,1));
});

test('Malformed MX, mixed null MX, non-string TXT and resolver errors never show green',async()=>{
  for (const bad of [null,{},'','mx.example','0 .','65536 mx.example','-1 mx.example','10 -bad.example',
    '1 mx..example','1 192.0.2.1','10 mx.company.example..',{priority:1,exchange:9},{priority:'1',exchange:'mx.example'}]) {
    const report=await inspect('v=spf1 -all','v=DMARC1; p=reject',bad);
    assert.notEqual(report.mx.status,'ok',JSON.stringify(bad));
    assert.notEqual(report.verdict,'ok');
  }
  assert.equal(Audit.mxResult({status:'ok',records:['0 .','1 mx.example']}).status,'error');
  for (const value of ['65536 mx.example','bad host','mx.example,malformed']) {
    assert.equal(audit({'MX Host':value}).status,'Manual Review');
  }
  for(const records of [[],[null],[''],[12],['"bad quote'],[['v=spf1 ',null]],undefined]) {
    const result=await Audit.auditDomain('company.example',{lookup:()=>({status:'ok',records})});
    for (const part of ['mx','spf','dmarc']) assert.notEqual(result[part].status,'ok');
  }
  const offline=await Audit.auditDomain('company.example',{lookup(){throw Error('offline');}});
  assert.equal(offline.verdict,'warning');
  const split=await inspect(['v=spf1 ','mx -all'],'"v=DMARC1; " "p=reject"');
  assert.equal(split.verdict,'ok');
});

function setEnv(t, values) {
  for (const [name,value] of Object.entries(values)) {
    const prev = process.env[name];
    t.after(()=>{if(prev===undefined) delete process.env[name];else process.env[name]=prev;});
    process.env[name]=value;
  }
}
const post = (body,headers={})=>({httpMethod:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(body)});
test('Pro activation distinguishes bad format, missing configuration and invalid credentials without echoing keys',async t=>{
  const key='CL-PRO-'+randomBytes(12).toString('hex');
  setEnv(t,{CYBERLEAD_WEB_PRO_KEYS:''});
  const check=async (input,expected,reason)=>{
    const resp=await web(post({key:input}));
    assert.equal(resp.statusCode,expected);
    assert.equal(JSON.parse(resp.body).error,reason);
    assert(!resp.body.includes(key));
    assert.equal(resp.headers['Cache-Control'],'no-store');
  };
  await check(key,503,'pro_not_configured');
  process.env.CYBERLEAD_WEB_PRO_KEYS=key.slice(0,-1);
  await check(key,503,'pro_configuration_invalid');
  process.env.CYBERLEAD_WEB_PRO_KEYS=key;
  await check(key.slice(0,-1),403,'invalid_key_format');
  await check(key+'X',403);
  await check(key,200);
});

test('Telegram and Slack reject missing or incorrect secrets and accept authenticated no-op calls only',async t=>{
  setEnv(t,{TELEGRAM_WEBHOOK_SECRET:'',TELEGRAM_BOT_TOKEN:'test',ADMIN_CHAT_ID:'1',SLACK_SIGNING_SECRET:''});
  const fetch=t.mock.method(globalThis,'fetch',async()=>{throw Error('unexpected network call');});
  const secret=randomBytes(20).toString('hex');
  assert.equal((await telegram(post({}))).statusCode,503);
  process.env.TELEGRAM_WEBHOOK_SECRET='unsupported secret';
  assert.equal((await telegram(post({}))).statusCode,503);
  process.env.TELEGRAM_WEBHOOK_SECRET=secret;
  const tg=value=>telegram(post({update_id:1},{'X-Telegram-Bot-Api-Secret-Token':value}));
  assert.equal((await tg('incorrect')).statusCode,403);
  assert.equal((await tg(secret)).statusCode,200);
  assert.equal((await slack(post({}))).statusCode,503);
  process.env.SLACK_SIGNING_SECRET=secret;
  const signed=(age,provided,body='ssl_check=1',handler=slack)=>{
    const stamp=String(Math.floor(Date.now()/1000)-age);
    const signature='v0='+createHmac('sha256',provided).update('v0:'+stamp+':'+body).digest('hex');
    return handler({httpMethod:'POST',body,headers:{'Content-Type':body==='ssl_check=1'?'application/x-www-form-urlencoded':'application/json',
      'X-Slack-Request-Timestamp':stamp,'X-Slack-Signature':signature}});
  };
  assert.equal((await signed(0,'wrong')).statusCode,401);
  assert.equal((await signed(360,secret)).statusCode,401);
  assert.equal((await signed(0,secret)).statusCode,200);
  const oversized=' '.repeat(1024*1024)+'{}';
  assert.equal((await signed(0,secret,oversized)).statusCode,401);
  assert.equal((await telegram({...post({},{'X-Telegram-Bot-Api-Secret-Token':secret}),body:oversized})).statusCode,413);
  setEnv(t,{SLACK_BOT_TOKEN:''});
  const direct = JSON.stringify({type:'event_callback',team_id:'T01',event_id:'Ev01',event:{
    type:'message',channel_type:'im',channel:'D01',user:'U01',files:[{id:'F01'}]}});
  for (const handle of [slack,slackFile]) {
    assert.equal((await signed(0,secret,'{',handle)).statusCode,400);
    assert.equal((await signed(0,'wrong',direct,handle)).statusCode,401);
    assert.equal((await signed(0,secret,direct,handle)).statusCode,503);
  }
  assert.equal(fetch.mock.callCount(),0);
});

test('Clay relay requires configured access and exact destination before sending to a stub',async t=>{
  const access=randomBytes(16).toString('hex');
  setEnv(t,{CLAY_PREVIEW_ACCESS_KEY:' '.repeat(24)});
  const fetch=t.mock.method(globalThis,'fetch',async()=>new Response('ok'));
  const input={url:'https://api.clay.com/v3/sources/webhook/fixture-only',lead:{Email:'lea@company.example'},token:'',key:'0'.repeat(64)};
  const request = (data=input,key=access)=>clay(post(data,{'X-Preview-Access':key}));
  assert.equal((await request()).statusCode,503);
  process.env.CLAY_PREVIEW_ACCESS_KEY=access;
  assert.equal((await request(input,'wrong')).statusCode,403);
  assert.equal((await request({...input,url:input.url.replace('api.clay.com','example.org')})).statusCode,400);
  assert.equal(fetch.mock.callCount(),0);
  for (const extra of [{Notes:'Stop'},{Email:'bad address'},{'Email Status':'maybe'},{'Subscription Status':'unsubscribed'},
    {'Verified At':'2099-12-01'},{'Catch-all':'true'},{'Bounce Date':'2020-01-01'}]) {
    assert.equal((await request({...input,lead:{...input.lead,...extra}})).statusCode,422);
  }
  assert.equal(fetch.mock.callCount(),0);
  assert.equal((await request()).statusCode,200);
  assert.equal(fetch.mock.callCount(),1);
  assert.equal(fetch.mock.calls[0].arguments[1].redirect,'error');
});

test('Source MX and verification timestamps survive remapping and conflicting duplicate headers',()=>{
  const base=lead(1,{});
  for (const [name,value] of [['MX Host','0 .'],['MX Host','99999 mx.example'],['Prospeo Verification Date','2099-12-01']]) {
    const headers=[...Object.keys(base),name,name];
    const records=[[...Object.values(base),'',value]];
    const map=Audit.detect(headers);
    map.verifiedAt=map.mxHost=-1;
    const rows=Audit.run(records,map,{now},Audit.campaignSuppression());
    assert.notEqual(rows[0].status,'Ready',name);
    assert.equal(Router.buildExport(rows,'instantly',false).data.length,0);
  }
  const both = audit({Notes:'Abuse; do_not_mail'});
  assert(both.signals.optedOut && both.signals.complaint);
});

test('Neither a held review file nor a quarantine file can be reimported into a campaign',()=>{
  for (const item of [{'Bounce Date':'2020-03-19'},{'Last Verified':'2099-01-01'},{'Email Status':'catch_all'}]) {
    for (const kind of ['review','quarantine']) {
      const file=Router.buildExport([audit(item)],kind);
      assert.equal(file.data.length,1);
      const csv=Audit.CSV.unparse([file.headers,...file.data]);
      const [headers,...data]=Audit.CSV.parse(csv).data;
      const rows=Audit.run(data,Audit.detect(headers),{strictVerification:false,now},Audit.campaignSuppression());
      assert.notEqual(rows[0].status,'Ready',kind);
      for (const platform of Object.keys(Router.platforms)) {
        assert.equal(Router.buildExport(rows,'instantly',false,platform).data.length,0);
      }
    }
  }
});

test('Web activation counts are bounded by address and expire without exposing identifiers', async t=>{
  const key='CL-AGENCY-'+randomBytes(13).toString('hex');
  setEnv(t,{CYBERLEAD_WEB_PRO_KEYS:key});
  let clock = Date.now();
  t.mock.method(Date,'now',()=>clock);
  const check=(ip,input)=>web(post({key:input},{'X-Nf-Client-Connection-Ip':ip}));
  const client='192.0.2.77';
  for(let i=0;i<8;i++) assert.equal((await check(client,'short')).statusCode,403);
  const limited=await check(client,key);
  assert.equal(limited.statusCode,429);
  assert.equal(limited.headers['Retry-After'],'60');
  assert.equal(JSON.parse(limited.body).pro,false);
  assert(!limited.body.includes(key) && !limited.body.includes(client));
  assert.equal((await check('2001:db8::1',key)).statusCode,200);
  clock+=60000;
  assert.equal((await check(client,key)).statusCode,200);
});
