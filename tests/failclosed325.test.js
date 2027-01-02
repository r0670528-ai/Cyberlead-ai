import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import * as Audit from '../core/auditorEngine.js';
import * as Router from '../core/platformAdapter.js';
import { handler as clay } from '../netlify/functions/clay-webhook.js';

const now = Date.parse('2026-12-30T12:00:00Z');
function audit(fields) {
  const item = { Email:'lea@company1.example', 'First Name':'Lea', 'Last Name':'Jo', Company:'Team One',
    'LinkedIn URL':'https://linkedin.com/in/lea-1', 'Email Status':'valid', ...fields };
  return Audit.run([Object.values(item)],Audit.detect(Object.keys(item)),{strictVerification:true,now},Audit.campaignSuppression())[0];
}
function campaignRows(row) {
  return Object.keys(Router.platforms).map(platform=>Router.buildExport([row],'instantly',false,platform).data.length);
}

const excluded = {
  'Email Valid':['false','No'], 'Is Valid':['false'], Deliverable:['no'], Emailable:['no'], Contactable:['no'], 'Valid Email':['No'],
  'Email State':['undeliverable'], 'Email Verdict':['invalid'], MillionVerifier:['invalid'], 'Bouncer Status':['undeliverable'],
  'Date Unsubscribed':['2025-01-01'], 'Complained At':['2025-01-01'], 'Marked As Spam':['true'], 'Reported Spam':['true'],
  DNE:['yes'], 'Is Role':['true'], 'Accepts Marketing':['no','false'], Newsletter:['unsubscribed'], 'Email Preferences':['opted out'],
  Reply:['unsubscribe'], Response:['stop'], Sentiment:['unsubscribe'], Disposition:['Do not contact'], Outcome:['Unsubscribed'],
  Reason:['unsubscribed'], Segment:['Unsubscribed'], Audience:['Suppressed'], Rating:['DNC'], Type:['Do not contact'],
  State:['undeliverable'], 'Статус':['Отписался'],
};
const held = {
  Verified:['false','no',''], 'Email Verified':['false'], 'Email Quality':['bad','risky'], 'Email Preference':['none'],
  Description:['asked to unsubscribe'], 'Bounce Reason':['550 no such user'], 'Checked At':['2099-01-01','2020-01-01'],
  'Date Verified':['2099-01-01'], 'Last Checked':['2020-01-01'], 'Email Checked At':['2020-01-01'],
};
const allowed = {
  'Email Valid':['true'], Verified:['yes'], Deliverable:['TRUE'], 'Accepts Marketing':['yes'], 'Email Quality':['good'],
  'Bounce Rate':['0.2'], 'Bounce Count':['0'], State:['California'], Type:['Customer'], Role:['Founder'], Description:['SaaS firm'],
  Tags:['Blockchain'], 'Phone Status':['invalid'], Opener:[''], 'Checked At':['2026-12-01'], Segment:['Not unsubscribed'],
  'Valid Email':['lea@company1.example'], 'Company Description':['Optical sensors; adoption tools'],
};
for (const [status,fixtures] of [['Excluded',excluded],['Manual Review',held],['Ready',allowed]]) {
  for (const [column,values] of Object.entries(fixtures)) {
    test('Fail closed · '+column+' → '+status,()=>{
      for (const value of values) {
        const row = audit({[column]:value});
        assert.equal(row.status,status,column+' = '+value+' · '+row.reasons.join('; '));
        assert(campaignRows(row).every(count=>count===Number(status==='Ready')));
      }
    });
  }
}

test('Direct SPF lookup terms above the limit of 10 need review',async()=>{
  const check = async spf=>(await Audit.auditDomain('company.example',{lookup:async(name,type)=>({
    status:'ok', records:[type==='MX'?'10 mx.company.example':name.startsWith('_')?'v=DMARC1; p=reject':name==='company.example'?spf:'v=spf1 ip4:192.0.2.1 -all'],
  })}));
  const includes = n=>Array.from({length:n},(_,i)=>'include:s'+i+'.example').join(' ');
  assert.equal((await check('v=spf1 '+includes(10)+' -all')).verdict,'ok');
  const over = await check('v=spf1 '+includes(10)+' mx -all');
  assert.equal(over.verdict,'warning');
  assert.match(over.spf.issue,/11 DNS lookups/);
  assert.equal((await check('v=spf1 '+includes(10)+' ip4:192.0.2.1 -all')).verdict,'ok');
  assert.equal((await check('v=spf1 '+includes(10)+' -all redirect=a.example')).verdict,'ok');
});

test('Clay relay applies the server blocklist',async t=>{
  const access = randomBytes(16).toString('hex');
  const names = {CLAY_PREVIEW_ACCESS_KEY:access,CYBERLEAD_BOT_SUPPRESSION:'lea@company.example, blocked.example'};
  for (const [name,value] of Object.entries(names)) {
    const previous = process.env[name];
    t.after(()=>{ if (previous===undefined) delete process.env[name]; else process.env[name]=previous; });
    process.env[name] = value;
  }
  const fetch = t.mock.method(globalThis,'fetch',async()=>new Response('ok'));
  const send = Email=>clay({httpMethod:'POST',headers:{'x-preview-access':access},body:JSON.stringify({
    url:'https://api.clay.com/v3/sources/webhook/fixture-only',lead:{Email},token:'',key:'0'.repeat(64)})});
  assert.equal((await send('lea@company.example')).statusCode,422);
  assert.equal((await send('max@sub.blocked.example')).statusCode,422);
  assert.equal(fetch.mock.callCount(),0);
  assert.equal((await send('max@company.example')).statusCode,200);
  process.env.CYBERLEAD_BOT_SUPPRESSION='blocked.example,broken@@example';
  assert.equal((await send('max@company.example')).statusCode,503);
  assert.equal(fetch.mock.callCount(),1);
});

test('An @ inside a verification field cannot silence a veto or validate another address',()=>{
  for (const value of ['invalid (see contact@company.example)','false; old@company.example','valid @','else@company.example']) {
    const row=audit({'Valid Email':value});
    assert.notEqual(row.status,'Ready',value);
    assert(campaignRows(row).every(n=>n===0));
  }
  assert.equal(audit({'Valid Email':'LEA@company1.example'}).status,'Ready');
});
