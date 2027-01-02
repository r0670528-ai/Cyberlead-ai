// Public, synthetic fixtures only. No live DNS, credentials or message delivery.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHmac } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import * as A from '../core/auditorEngine.js';
import * as Router from '../core/platformAdapter.js';
import * as Shield from '../core/complianceShield.js';
import { analyzeCopy } from '../core/spamShield.js';
import { auditCSV, execute } from '../netlify/lib/bot-engine.js';
import { handler as activate } from '../netlify/functions/web-access.js';
import { handler as telegram } from '../netlify/functions/telegram.js';
import { handler as slack } from '../netlify/functions/slack.js';
import { handler as clay } from '../netlify/functions/clay-webhook.js';

const lead = (n, fields={})=>({
  Email:'member'+n+'@team'+n+'.example','First Name':'Anne','Last Name':'Smith', Company:'Team '+n,
  'Email Status':'valid','LinkedIn URL':'https://www.linkedin.com/in/person-'+n, ...fields,
});
function table(items) {
  const headers=[...new Set(items.flatMap(Object.keys))];
  return [headers,...items.map(x=>headers.map(name=>x[name]??''))];
}
function audit(items,options={},stop=[],remap) {
  const [headers,...records]=table(items);
  const map=A.detect(headers);
  remap?.(map,headers);
  return A.run(records,map,{strictVerification:true,cap:0,...options},A.campaignSuppression(stop));
}
function onlyAllowed(rows,expected) {
  for (const platform of Object.keys(Router.platforms)) {
    const {data}=A.buildExport(rows,'instantly',false,platform);
    assert.deepEqual(data.map(record=>record[0]),expected.map(n=>
      ['heyreach','expandi'].includes(platform)?lead(n)['LinkedIn URL']:lead(n).Email),platform);
  }
  assert.deepEqual(A.buildExport(rows,'clay',false).data.map(record=>record[0]),expected.map(n=>lead(n).Email));
}

const vetoes = {
  'CRM DNC':'TRUE','HubSpot Opt-Out':'yes','Customer opt out':'YES','Subscriber unsubscribed':'true',
  'Marketing Emails Allowed':'no','Is Disposable Email':'1','Stop Sending':'TRUE','Deny list':'yes',
  'Not subscribed':'yes','No Contact':'true','Blocked from email':'yes','Contact tags':'Consent revoked',
  'Email is risky':'yes','Email Risk Level':'HIGH','Catch all emails':'true','Catch All Score':'0.91',
  'Tags':'risky','Notes':'VIP; catch-all','Segment':'accept_all','Labels':'High risk',
};
for (const [header,value] of Object.entries(vetoes)) {
  test('Cross-audit · '+header+' survives remapping and all campaign formats',()=>{
    for (const strictVerification of [false,true]) {
      const row=audit([lead(1,{[header]:value})],{strictVerification},[],map=>{
        for (const key of ['verification','catchAll','domainStatus']) A.setMapping(map,key,-1);
      })[0];
      assert.notEqual(row.status,'Ready');
      onlyAllowed([row],[]);
    }
  });
}

test('Exact CRM labels retain negative controls and spread catch-all evidence to the domain',()=>{
  const rows=audit([
    lead(1,{Notes:'Not catch-all','Email Risk':'low',Tags:'Blockchain'}),
    lead(2,{Notes:'VIP, catch=all','Email Risk':'0%'}),
    lead(3,{Email:'bob@team2.example','Email Risk':'low'}),
    lead(4,{Notes:'catch-all: no','Email Risk':'0',Tags:'Not opted out'}),
  ]);
  assert(rows[1].quarantine && rows[2].quarantine);
  onlyAllowed(rows,[1,4]);
});
test('Multi-address opt-outs survive delimiters, quoted newlines, order and angle brackets',()=>{
  for (const delimiter of [',',';','\t','|']) for (const reverse of [false,true]) {
    const contacts=[lead(1,{Tags:'VIP\nopted out','Additional Emails':'first@other.example; Anna <MEMBER2@team2.example> | '+lead(3).Email}),
      lead(2),lead(3),lead(4)];
    const file=A.CSV.unparse(table(reverse?contacts.reverse():contacts),{delimiter,quotes:true});
    const {data,errors}=A.CSV.parse('\ufeff'+file);
    assert.deepEqual(errors,[]);
    const rows=A.run(data.slice(1),A.detect(data[0]),{strictVerification:true},A.campaignSuppression());
    assert.equal(rows.filter(row=>row.consentBlocked).length,3);
    onlyAllowed(rows,[4]);
  }
  const rows=audit([lead(0,{Email:lead(2).Email+', '+lead(3).Email,Tags:'Unsubscribed'}),lead(2),lead(3)]);
  onlyAllowed(rows,[]);
});
test('Blocklist reads spare address headers and vetoes display names including at export',()=>{
  const list=A.readSuppression('Email,Email 2\none@team.example,two@team.example','block.csv');
  assert.deepEqual(list,['one@team.example','two@team.example']);
  const entry=lead(1,{'Secondary Email':'Name <two@team.example>'});
  onlyAllowed(audit([entry],{},list),[]);
  assert.equal(A.buildExport(audit([entry]),'instantly',false,'smartlead','',A.campaignSuppression(list)).data.length,0);
});
test('A custom safety mapping cannot be cleared to remove an existing veto',()=>{
  for (const [key,value] of [['verification','risky'],['catchAll','true'],['email','a@blocked.example']]) {
    const row=audit([lead(1,{Custom:value})],{},['blocked.example'],(m,h)=>{
      const original=m[key];
      A.setMapping(m,key,h.indexOf('Custom'));
      A.setMapping(m,key,original);
    });
    onlyAllowed(row,[]);
  }
});
test('Both worker exports apply source vetoes before recipient DNS',async t=>{
  const domains=[];
  t.mock.method(Resolver.prototype,'resolveMx',async d=>{domains.push(d);return [{priority:10,exchange:'mx.example'}]});
  const entries=[lead(1,{Notes:'catch_all'}),lead(2,{Tags:'risky'}),lead(3,{'HubSpot Opt-Out':'yes'}),
    lead(4,{'Additional Emails':lead(5).Email+'; alternate@more.example',Tags:'DNC'}),lead(5),lead(6)];
  const result=await auditCSV(A.CSV.unparse(table(entries)),'Free');
  assert.deepEqual(domains,['team6.example']);
  assert.equal(result.files.length,2);
  for (const file of result.files) assert.deepEqual(A.CSV.parse(file.bytes.toString()).data.slice(1).map(r=>r[0]),[lead(6).Email]);
});
test('CSV rejects unsupported control data and excessive column counts before audit',()=>{
  for (const input of ['Email,Status\na@example.org,unsub\u0000scribed','A,B\n\uFFFD,OK',','.repeat(2048)]) {
    const result=A.CSV.parse(input);
    assert(result.errors.length);
    assert(!result.data.length);
  }
});
test('Spreadsheet markers remain literal even behind whitespace and zero-width formatting',()=>{
  const values=['  =42','\u200B+42','＝42','\tvalue','-42','＠text','regular, "quoted"'];
  const {csv}=A.checkedCSV(A.CSV,{headers:['Value'],data:values.map(v=>[v])});
  const result=A.CSV.parse(csv).data.slice(1).flat();
  assert.deepEqual(result,values.map((v,i)=>i===values.length-1?v:"'"+v));
});

const mx=A.mxResult({status:'ok',records:['10 mx.example.']});
const live={mx:new Map([['team1.example',mx]]),mxApplied:true};
const copy=analyzeCopy('Can we compare notes?');
test('Readiness checks evidence, live MX, partial coverage and holds without rounding up',()=>{
  const [good]=audit([lead(1)],live);
  assert.equal(Shield.readiness([good],copy).score,100);
  const bare=lead(1);delete bare['Email Status'];
  assert.equal(Shield.readiness(audit([bare],{...live,strictVerification:false}),copy).score,85);
  for(const forged of [{hosts:[]},{hosts:['bad host']},{hosts:'not an array'},{imported:true}]) {
    const changed={...good,mx:{...mx,...forged}};
    assert(!Shield.preExportGuard(changed));
    assert.equal(Shield.readiness([changed],copy).score,0);
  }
  const held=audit([lead(2,{Tags:'risky'})])[0];
  assert.equal(Shield.readiness([...Array(49999).fill(good),held],copy).score,99);
  assert.equal(Shield.readiness([good],copy,true).score,0);
  assert.equal(Shield.flightScore(2,1),0);
  assert.equal(Shield.flightScore(-1,2),0);
});
test('A mathematically exact 2% risk triggers throttling with fractional weights',()=>{
  const rows=[{catchAll:true},...Array.from({length:5},()=>({verified:true}))];
  const result=Shield.simulate(rows,[],{rawDaily:6,cleanDaily:0,catchRate:10});
  assert.equal(result.raw.firstHold,1);
  assert.equal(result.raw.catchDay,1);
  assert.equal(Shield.simulate(rows,[],{rawDaily:6,cleanDaily:0,catchRate:9.9}).raw.firstHold,null);
});

const root='sender.example', policy='v=DMARC1; p=reject', terminal='v=spf1 ip4:192.0.2.1 -all';
function inspect(record,{dmarc=policy,child=()=>[terminal],host=root,deadlineMs=500}={}) {
  return A.auditDomain(host,{deadlineMs,lookup:async(name,type)=>{
    const records=type==='MX'?['10 mx.example.']:name.startsWith('_dmarc.')?[dmarc]:
      name===root?[record]:await child(name);
    return {status:'ok',records};
  }});
}
test('SPF recursively counts include, redirect, repeated hosts and local terms',async()=>{
  for (const n of [1,9,10,11,100]) {
    const seen=[];
    const result=await inspect('v=spf1 include:s1.example -all',{child:host=>{
      seen.push(host);
      const step=Number(host.slice(1).split('.')[0]);
      return [step===n ? terminal : 'v=spf1 redirect=s'+(step+1)+'.example'];
    }});
    assert.equal(result.verdict,n>10?'warning':'ok');
    assert.equal(seen.length,Math.min(n,10));
  }
  let requests=0;
  const report=await inspect('v=spf1 '+('include:_spf.example ').repeat(6)+'-all',{child:()=>{
    requests++;
    return ['v=spf1 mx -all'];
  }});
  assert.equal(requests,1);
  assert.match(report.spf.issue,/10/);
  assert.equal(report.verdict,'warning');
  assert.equal((await inspect('v=spf1 redirect=_spf.example')).verdict,'ok');
  assert.equal((await inspect('v=spf1 a -all redirect=sender.example')).verdict,'ok');
});
test('SPF recursion, unavailable dependencies and malformed or unbounded senders never pass',async()=>{
  for (const child of [
    ()=>[],()=>null,()=>[null],()=>[terminal,terminal],()=>['v=spf1 include:sender.example. ~all'],
    ()=>['v=spf1 redirect=_spf.example'],()=>['v=spf1 ip4:999.2.3.4 -all'],()=>['v=spf1 +all'],
    ()=>{throw Error('offline')},()=>new Promise(()=>{}),
  ]) {
    const result=await inspect('v=spf1 include:_spf.example -all',{child,deadlineMs:25});
    assert.equal(result.verdict,'warning');
    assert(result.spf.issue);
  }
  for(const record of ['v=spf1 -all','v=spf1 +all','v=spf1 a/00 ~all','v=spf1 ip4:0.0.0.0/0 -all',
    'v=spf1 ip6:::/0 -all','v=spf1 mx\t-all','v=spf1 include:%{ir}.%{v}.%{d}.spf.example ~all']) {
    assert.notEqual((await inspect(record)).verdict,'ok',record);
  }
});
test('DMARC reporting is optional, test mode and contradictory tags require review',async()=>{
  for (const suffix of ['','; t=n','; rua=mailto:a@x.example','; ruf=mailto:b@x.example']) {
    assert.equal((await inspect(terminal,{dmarc:policy+suffix})).verdict,'ok');
  }
  for (const dmarc of ['v=dmarc1; p=reject','v=DMARC1; t=y; p=quarantine',...['t=y','t=maybe','v=DMARC1','fo=0:1',
    'pct=101','psd=bad','p=none','rua=','ruf=mailto:not-mail'].map(tag=>policy+'; '+tag)]) {
    const r=await inspect(terminal,{dmarc});
    assert.notEqual(r.verdict,'ok',dmarc);
    assert.notEqual(r.dmarc.status,'ok',dmarc);
  }
});
test('Malformed sending domains cannot cause positive DNS results or a network call',async()=>{
  let calls=0;
  for(const name of [null,undefined,'','-x.example','a..b.example','example','bad name.example','a@b.example','192.0.2.1',
    'example.org/path','example.org..','x'.repeat(64)+'.example']) {
    const result=await A.auditDomain(name,{lookup:()=>{calls++;return {status:'ok',records:[]}}});
    assert.notEqual(result.verdict,'ok');
  }
  assert.equal(calls,0);
  for(const name of ['https:///broken.example','http:invalid.example','https://bad\\example.org','/example.org']) assert.equal(A.domain(name),'');
  assert.equal(A.domain('https://www.Good.example/path'),'good.example');
});
test('DoH distinguishes DNS owner, linked aliases, monitoring errors and unrelated answers',async t=>{
  const a={name:'company.example.',type:5,data:'alias.example.'};
  const b={name:'alias.example.',type:15,data:'10 mail.example.'};
  let answer;
  t.mock.method(globalThis,'fetch',async()=>Response.json(answer));
  for (answer of [{Status:0,Answer:[b]},{Status:0,Answer:[a,{...a,name:'alias.example.',data:a.name}]},
    {Status:0,TC:true,Answer:[a,b]},{Status:2},{Status:0,Answer:[null]}]) {
    await assert.rejects(A.dns('company.example','MX'));
  }
  answer={Status:0,Answer:[b,a]};
  assert.equal(A.mxResult(await A.dns('company.example','MX')).status,'found');
  answer={Status:0,Answer:[]};
  assert.equal(A.mxResult(await A.dns('company.example','MX')).status,'missing');
});
test('The default browser transport permits static SPF names, isolates failed DNS answers and never sends cookies',async t=>{
  const seen=[];
  t.mock.method(globalThis,'fetch',async(url,options)=>{
    const {name,type}=Object.fromEntries(url.searchParams);
    seen.push(name);
    assert.equal(options.credentials,'omit');
    const data=type==='MX'?'10 mx.example.':name===root?'v=spf1 include:_spf.example -all':
      name.startsWith('_dmarc.')?policy:terminal;
    return Response.json({Status:0,Answer:[{name,type:type==='MX'?15:16,data}]});
  });
  assert.equal((await A.auditDomain(root)).verdict,'ok');
  assert.deepEqual(seen.sort(),[root,root,'_dmarc.'+root,'_spf.example'].sort());
});
test('Bot uses the same SPF tree, TXT chunks and test-mode policy',async t=>{
  t.mock.method(Resolver.prototype,'resolveMx',async()=>[{priority:1,exchange:'mx.example'}]);
  t.mock.method(Resolver.prototype,'resolveTxt',async name=>[name.startsWith('_dmarc.')?[policy,'; t=y']:
    name.includes('_domainkey')?['v=DKIM1; p=QUJDRA==']:['v=spf1 include:',root,' -all']]);
  const result=await execute({name:'dns',arg:root+' selector'});
  assert.match(result,/Circular SPF/);
  assert.match(result,/DMARC test mode/);
  assert.match(result,/Review DNS/);
});

function env(t,settings){
  for(const [name,value] of Object.entries(settings)){
    const before=process.env[name];
    t.after(()=>{if(before===undefined)delete process.env[name];else process.env[name]=before});
    process.env[name]=value;
  }
}
function post(input,headers={}){
  return {httpMethod:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(input)};
}
function privateResponse(reply,status){
  assert.equal(reply.statusCode,status);
  const headers=new Headers(reply.headers);
  assert(!headers.has('access-control-allow-origin'));
  assert.equal(headers.get('cache-control'),'no-store');
  assert.equal(headers.get('x-content-type-options'),'nosniff');
  assert.match(headers.get('content-type'),/^application\/json/);
}

test('Netlify routes reject unsupported methods without granting cross-origin access',async()=>{
  for (const handle of [activate,slack,clay,telegram]) {
    for(const httpMethod of ['GET','OPTIONS','PUT','DELETE']) {
      const response=await handle({httpMethod,headers:{origin:'https://outside.example'}});
      privateResponse(response,405);
    }
  }
});
test('Web Pro rejects non-string keys, malformed bodies and unrelated fields without server errors',async t=>{
  const key='CL-PRO-'+randomBytes(13).toString('hex');
  env(t,{CYBERLEAD_WEB_PRO_KEYS:key});
  for (const value of [[key],null,false,123,{key},key.slice(0,-3),' '+key]){
    const response=await activate(post({key:value}));
    privateResponse(response,typeof value==='string'?403:400);
    assert(!response.body.includes(key));
  }
  for(const request of [post(null),post({key,unexpected:'x'}),{...post({key}),body:'{'},{...post({key}),isBase64Encoded:true}]) {
    privateResponse(await activate(request),400);
  }
  privateResponse(await activate(post({key},{'content-type':'text/plain'})),415);
  privateResponse(await activate(post({key})),200);
});
test('Clay relay cannot forward unverified alternate addresses, risky data or noncanonical destinations',async t=>{
  const access=randomBytes(16).toString('hex');
  env(t,{CLAY_PREVIEW_ACCESS_KEY:access,CYBERLEAD_BOT_SUPPRESSION:''});
  const stub=t.mock.method(globalThis,'fetch',async()=>new Response('ok'));
  const base={url:'https://api.clay.com/v3/sources/webhook/fixture-only',lead:{Email:lead(1).Email},token:'',key:'0'.repeat(64)};
  const request=extra=>clay(post({...base,...extra},{'x-preview-access':access}));
  for(const fields of [{'Email 2':lead(2).Email},{Tags:'risky'},{Notes:'accept_all'},{Opener:'As an AI'},{'Marketing Emails Allowed':'false'}]) {
    privateResponse(await request({lead:{...base.lead,...fields}}),422);
  }
  for(const opts of [{url:[base.url]},{url:base.url+'?'},{url:base.url+'#'},{token:'a\nb'},{token:' '},{key:'z'.repeat(64)}]) {
    privateResponse(await request(opts),400);
  }
  assert.equal(stub.mock.callCount(),0);
  privateResponse(await request({}),200);
  assert.equal(stub.mock.callCount(),1);
});
test('Authenticated Slack and Telegram malformed envelopes cannot issue messages',async t=>{
  const secret=randomBytes(20).toString('hex');
  env(t,{SLACK_SIGNING_SECRET:secret,TELEGRAM_WEBHOOK_SECRET:secret,TELEGRAM_BOT_TOKEN:'test-only',ADMIN_CHAT_ID:'1'});
  const stub=t.mock.method(globalThis,'fetch',async()=>{throw Error('No network')});
  for (const invalid of [null,[],42,'not an event']) {
    privateResponse(await telegram(post(invalid,{'x-telegram-bot-api-secret-token':secret})),400);
  }
  const timestamp=String(Math.floor(Date.now()/1000));
  for (const [body,type] of [
    ['team_id=missing&user_id=U1&text=help','application/x-www-form-urlencoded'],
    [JSON.stringify({type:'url_verification',challenge:null}),'application/json']
  ]) {
    const signature='v0='+createHmac('sha256',secret).update('v0:'+timestamp+':'+body).digest('hex');
    privateResponse(await slack({httpMethod:'POST',body,headers:{'content-type':type,'x-slack-request-timestamp':timestamp,'x-slack-signature':signature}}),400);
  }
  assert.equal(stub.mock.callCount(),0);
});

test('CRM notes must not manufacture opt-outs by joining unrelated words',()=>{
  const notes=['Meeting scheduled on Tuesday','Brandon Taylor','First opportunity','Last Opened',
    'My customer is top-tier','Nonstop growth in 2026','Not a catch-all','Not risky',
    'Not risky, VIP','Don Taylor','Building a one-stop shop'];
  const denials=['Do Not Email','Please STOP','Don’t email','S_T_O_P','StopSending','DoNotContact',
    'stoplist','Stopped','DoNotUse','PleaseStop','StopNotifications','DoNotSubscribe','DontWrite','AccountStopEmail','No contact','Objection to marketing','One-stop shop; STOP',
    'not risky, risky','Not a catch-all; catch-all','VIP | opt_out','not risky; do-not-mail'];
  const rows=audit([...notes,...denials].map((Notes,i)=>lead(i,{Notes})));
  for (const [i,note] of notes.entries()) assert.equal(rows[i].status,'Ready',note);
  for (const [i,note] of denials.entries()) {
    const row=rows[i+notes.length];
    assert.notEqual(row.status,'Ready',note);
    if(!note.includes('risky') && !note.includes('catch-all')) assert(row.consentBlocked,note);
  }
  onlyAllowed(rows,notes.map((_,i)=>i));
  for (const status of ['Not risky','Not a catch-all']) {
    const [row]=audit([lead(1,{'Email Status':status})]);
    assert.notEqual(row.status,'Ready','A negative risk label is not a positive verification');
  }
});
test('Typographic hyphens survive normalization, verification and CSV export',()=>{
  for (const dash of ['-','\u2010','\u2011']) {
    const rows=audit([lead(1,{'First Name':'HEE'+dash+'JIN'})]);
    assert.equal(rows[0].data.first,'Hee'+dash+'Jin');
    onlyAllowed(rows,[1]);
    assert(A.buildExport(rows,'instantly',false).data[0].includes('Hee'+dash+'Jin'));
  }
});
test('Excel separator directives and leading blank rows preserve consent, embedded quotes and limits',()=>{
  for (const delimiter of [',',';','|','\t']) {
    const entries=[lead(1,{Notes:'VIP\nopted out'}),lead(2,{Company:'R&D, "West"'}),lead(3)];
    const body=A.CSV.unparse(table(entries),{delimiter,quotes:true});
    for (const prefix of ['\ufeffsep='+delimiter+'\r\n','\n'.repeat(14)]) {
      const {data,errors}=A.CSV.parse(prefix+body,{skipEmptyLines:'greedy',preview:3});
      assert.deepEqual(errors,[]);
      assert.deepEqual(data,table(entries).slice(0,3));
      const rows=A.run(data.slice(1),A.detect(data[0]),{strictVerification:true},A.campaignSuppression());
      assert.equal(rows[0].status,'Excluded');
      onlyAllowed(rows,[2]);
    }
    const wide='A'+(delimiter+'A').repeat(2048);
    assert.equal(A.CSV.parse(wide).errors[0]?.code,'TooManyColumns');
  }
  assert.deepEqual(A.CSV.parse('sep=,Email\nvalue,member@team.example').data[0],['sep=','Email']);
  for (const bad of ['\u0000','\ufffd']) {
    assert.equal(A.CSV.parse('sep=;\nEmail;Status\nx@example.org;unsub'+bad+'scribed').errors[0].code,'InvalidEncoding');
  }
});
test('Bot CSV worker counts records only, enforcing 100/101 even with Excel sep and blank lines',async t=>{
  env(t,{CYBERLEAD_BOT_SUPPRESSION:''});
  const domains=[];
  t.mock.method(Resolver.prototype,'resolveMx',async d=>{domains.push(d);return [{priority:1,exchange:'mx.example'}]});
  const rows=Array.from({length:101},(_,i)=>lead(i,{Notes:i?'STOP':'Meeting scheduled on Tuesday'}));
  const file=n=>'\ufeffsep=;\r\n'+'\r\n'.repeat(14)+A.CSV.unparse(table(rows.slice(0,n)),{delimiter:';'});
  await assert.rejects(auditCSV(file(101),'Free'),/Free allows 100 rows/);
  assert.deepEqual(domains,[]);
  const result=await auditCSV(file(100),'Free');
  assert.deepEqual(domains,['team0.example']);
  assert.equal(result.files.length,2);
  for (const file of result.files) assert.deepEqual(A.CSV.parse(file.bytes.toString()).data.slice(1).map(r=>r[0]),[lead(0).Email]);
});
test('SPF dual-family prefixes are checked for unrestricted authorization, including dependencies',async()=>{
  for(const term of ['a/0','mx//0','+a:sender.example/0//64','mx:vendor.example/24//0']) {
    const record='v=spf1 '+term+' -all';
    assert.equal((await inspect(record)).spf.status,'warning',term);
    assert.equal((await inspect('v=spf1 include:a.example ~all',{child:()=>[record]})).spf.status,'warning',term);
  }
  for(const term of ['mx/24//64','a//64','-a/0','?mx//0']) {
    assert.equal((await inspect('v=spf1 '+term+' ip4:192.0.2.1 -all')).verdict,'ok',term);
  }
});
test('TXT presentation whitespace is distinct from bytes inside a published SPF policy',async()=>{
  for (const bad of [' '+terminal,[' v=spf1 ','mx -all'],'" v=spf1 mx -all"']) {
    assert.notEqual((await inspect(bad)).verdict,'ok');
    assert.notEqual((await inspect('v=spf1 include:a.example -all',{child:()=>[bad]})).verdict,'ok');
  }
  assert.equal((await inspect('  "v=spf1 " "mx -all"  ')).verdict,'ok');
});
test('DKIM selector checks distinguish incomplete base64 from TXT chunk boundaries',async()=>{
  for (const [key,expected] of [['A','invalid'],['QQ=','invalid'],['AAAA==','invalid'],['QUJD RA==','published'],['abcd','published']]) {
    const result=await A.auditDomain(root,{selectors:['check'],lookup:async(name,type)=>({
      status:'ok',records:type==='MX'?['10 mx.example.']:name.includes('_domainkey')?[['v=DKIM1; p=',key]]:
        name.startsWith('_dmarc.')?[policy]:[terminal]
    })});
    assert.equal(result.dkim[0].status,expected,key);
    assert.equal(result.verdict,expected==='invalid'?'warning':'ok');
  }
});
test('Web Pro handles the JSON media type consistently across proxies',async t=>{
  const key='CL-PRO-'+randomBytes(13).toString('hex');
  env(t,{CYBERLEAD_WEB_PRO_KEYS:key});
  for (const [name,value,status] of [['CONTENT-TYPE','application/json',200],['Content-Type','Application/JSON ; charset=utf-8',200],
    ['Content-type','text/plain; application/json',415],['content-type',['application/json'],415]]) {
    privateResponse(await activate({...post({key}),headers:{[name]:value}}),status);
  }
});

test('Mock delivery failures keep private fixtures out of webhook replies and console logs',async t=>{
  const secret=randomBytes(20).toString('hex'), email=lead(71).Email;
  env(t,{TELEGRAM_WEBHOOK_SECRET:secret,TELEGRAM_BOT_TOKEN:secret,ADMIN_CHAT_ID:'1',
    CLAY_PREVIEW_ACCESS_KEY:secret,CYBERLEAD_BOT_SUPPRESSION:'',SLACK_SIGNING_SECRET:secret,
    SLACK_BOT_TOKEN:secret,CYBERLEAD_BOT_ORIGIN:'https://fixture.netlify.app',CYBERLEAD_PRO_KEYS:'',CYBERLEAD_AGENCY_KEYS:''});
  const logs=[];
  for(const name of ['log','warn','error','info','debug']) t.mock.method(console,name,(...args)=>logs.push(args.join(' ')));
  const stub=t.mock.method(globalThis,'fetch',async()=>{throw Error('Synthetic upstream failure '+secret+' '+email)});
  const tg=await telegram(post({update_id:100,message:{chat:{type:'private',id:10},from:{id:10},text:'/start'}},
    {'x-telegram-bot-api-secret-token':secret}));
  privateResponse(tg,502);
  const relay=await clay(post({url:'https://api.clay.com/v3/sources/webhook/fixture-only',lead:{Email:email},
    token:secret,key:'0'.repeat(64)},{'x-preview-access':secret}));
  privateResponse(relay,502);
  const body=JSON.stringify({type:'event_callback',team_id:'T1',event:{type:'message',channel_type:'im',
    channel:'D1',user:'U1',files:[{id:'F1'}],text:email}});
  const timestamp=String(Math.floor(Date.now()/1000));
  const signature='v0='+createHmac('sha256',secret).update('v0:'+timestamp+':'+body).digest('hex');
  const chat=await slack({httpMethod:'POST',body,headers:{'content-type':'application/json',
    'x-slack-request-timestamp':timestamp,'x-slack-signature':signature}});
  privateResponse(chat,503);
  assert.equal(stub.mock.callCount(),3);
  const output=JSON.stringify([tg,relay,chat,logs]);
  for(const marker of [secret,email,signature,'Synthetic upstream failure']) assert(!output.includes(marker));
});

test('CRM permission withdrawals and complaint timestamps veto all campaign formats',()=>{
  const flags=['Consent Revoked','Email Consent Withdrawn','Email Consent Denied','Opt-in revoked',
    'HubSpot Marketing Permission Refused','No email consent','Consent Withdrawal Date','ESP suppression',
    'Abuse Complaint','Marked as spam on','Reported as spam at'];
  for(const name of flags) {
    for(const strictVerification of [false,true]) {
      const rows=audit([
        lead(1,{[name]:/date| on| at/i.test(name)?'2026-01-21':'TRUE','Contact ID':'linked'}),
        lead(2,{[name]:'','Contact ID':'linked'}),
        lead(3,{[name]:'FALSE'}),lead(4,{[name]:'0'}),lead(5,{[name]:''})
      ],{strictVerification},[],map=>{A.setMapping(map,'verification',-1);A.setMapping(map,'id',-1);});
      assert.deepEqual(rows.map(row=>row.status),['Excluded','Excluded','Ready','Ready','Ready'],name);
      if (/complaint|spam/i.test(name)) assert(rows[0].signals.complaint,name);
      else assert(rows[0].consentBlocked,name);
      onlyAllowed(rows,[3,4,5]);
    }
  }
});
test('CRM labels recognize withdrawn email permission without conflating other channels',()=>{
  for(const label of ['Consent denied','Opt-in withdrawn','Not opted in','Permission revoked',
    'Revoked consent','No email consent','EmailConsentRevoked','Consent declined','Customer consent withdrawn yesterday']) {
    const rows=audit([lead(1,{Tags:'VIP; '+label,'Email 2':lead(2).Email}),lead(2),lead(3)]);
    assert(rows[0].consentBlocked && rows[1].consentBlocked,label);
    onlyAllowed(rows,[3]);
  }
  for(const fields of [{'SMS Consent Revoked':'TRUE'},{'Phone Permission Denied':'TRUE'},
    {Tags:'Opted in'},{Tags:'Consent not withdrawn'},{Tags:'Consent given'},{Tags:'SMS consent denied'}]) {
    onlyAllowed(audit([lead(1,fields)]),[1]);
  }
});
test('Both worker uploads withhold withdrawn permission and complaint domains before MX',async t=>{
  env(t,{CYBERLEAD_BOT_SUPPRESSION:''});
  const domains=[];
  t.mock.method(Resolver.prototype,'resolveMx',async d=>{domains.push(d);return [{priority:1,exchange:'mx.example'}]});
  const entries=[lead(1,{'Consent Revoked':'TRUE'}),lead(2,{'Abuse Complaint':'TRUE'}),lead(3,{Tags:'Not opted in'}),lead(4)];
  const result=await auditCSV(A.CSV.unparse(table(entries),{delimiter:';'}),'Free');
  assert.deepEqual(domains,['team4.example']);
  assert.equal(result.files.length,2);
  for(const file of result.files) assert.deepEqual(A.CSV.parse(file.bytes.toString()).data.slice(1).map(row=>row[0]),[lead(4).Email]);
});

test('Negative mailbox assertions cannot be overridden by a valid status beside them',()=>{
  for (const [field,status] of [['Email Unverified','Manual Review'],['Not verified','Manual Review'],
    ['Has unverified email','Manual Review'],['Is not deliverable','Excluded'],['Email not valid','Excluded']]) {
    const rows=audit([lead(1,{[field]:'true'}),lead(2,{[field]:'no'}),lead(3,{[field]:'0'})]);
    assert.deepEqual(rows.map(row=>row.status),[status,'Ready','Ready'],field);
    onlyAllowed(rows,[2,3]);
  }
});
