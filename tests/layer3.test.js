import test from 'node:test';
import assert from 'node:assert/strict';
import * as Audit from '../core/auditorEngine.js';
import * as Router from '../core/platformAdapter.js';
import * as Shield from '../core/complianceShield.js';
import * as Spam from '../core/spamShield.js';
import * as Proof from '../core/proof.js';

const headers = ['Email','First Name','Last Name','Company','LinkedIn URL','Email Status','Catch All','Domain Status','Last Verified','MX Host','Job Title','Opener','Source URL'];
const link = 'https://www.linkedin.com/in/ana-l/?utm_source=csv&trk=hello%3Dyes&q=thing';
const inputs = [
  ['ana@drift.example','Анна 🚀','López','Drift, "A" LLC',link,'verified','','valid','','aspmx.l.google.com','VP Sales','First line\r\n"second" line','https://drift.example/open'],
  ['test@other.example','Ann','A','Other Inc.','http://linkedin.com/in/ana-l'],
  ['sam@cove.example','SAM','LI','Cove GmbH','https://linkedin.com/company/cove','Verified','true'],
  ['support@wind.example','Cy','Tan','Wind'],
  ['name@park.example','Alice','Ko','Example','','','','parked'],
  ['name@expired.example','Alice','Ko','Example','','','','','2021-01-01'],
  ['name@invalid.example','Alice','Ko','Example','','Invalid'],
  ['name@optout.example','Alice','Ko','Example','','Catch-all'],
  ['r@clean.example','RILEY','DOE','Example Ltd.','https://linkedin.com/in/riley-1','verified','','valid','','my.mail.protection.outlook.com'],
  ['a@lost.example','Hari','Lee','Company Inc','','','','NXDOMAIN'],
  ['s@test.example','Sara','Li','Smith Co.','https://linkedin.com/company/test','','','','','','Director','I hope this email finds you well.','https://test.example'],
  ['a@mailinator.com','Kate','Ko','Example'],
].map(row => headers.map((_,i)=>row[i]??''));
const audit = records => Audit.run(records, Audit.detect(headers), {cap:0,now:Date.UTC(2026,11,1)}, Audit.suppression(['optout.example']));
const rows = audit(inputs);

test('input hints and custom opener auto-mapping',()=>{
  for (const [label, fields] of Object.entries({
    Apollo:['Company Name for Emails'], Prospeo:['Person Email','Person First Name'],
    Clay:['Clay Row ID'], 'Sales Navigator':['Sales Navigator URL'], 'Hunter.io':['Domain','Confidence'],
    Lusha:['Work Email 1'], 'Snov.io':['Prospect ID'],
  })) assert.equal(Audit.detectSchema(fields),label);
  assert.equal(Audit.detect(['My AI icebreaker v2','Personalization Source']).opener,0);
  assert.equal(Audit.detectSchema(['Email','First Name']),'Custom CSV');
});

test('UTF-8 BOM, multiline, delimiters and personal profiles',()=>{
  for (const delimiter of [',',';','\t','|']) {
    const parsed=Audit.CSV.parse('\uFEFF'+Audit.CSV.unparse([headers,...inputs],{delimiter,quotes:true}));
    assert.deepEqual(parsed.data,[headers,...inputs]);
    assert.deepEqual(parsed.errors,[]);
  }
  assert.equal(rows[0].data.first,'Анна');
  assert.equal(rows[0].data.company,'Drift, "A"');
  assert.equal(rows[0].data.linkedin,link);
  assert.equal(rows[1].code,'duplicate');
  assert.equal(rows[2].data.linkedin,'');
  assert.equal(rows[2].data.company,'Cove');
  assert.equal(rows[8].data.first,'Riley');
  assert.equal(rows[8].data.company,'Example');
  assert.equal(rows[4].code,'ghost');
  assert.equal(rows[5].status,'Manual Review');
  assert.equal(rows[6].code,'invalid');
  assert.equal(rows[7].code,'suppression');
  assert.equal(rows[9].code,'ghost');
  assert.equal(rows[11].code,'guard');
  assert.ok(rows[10].naturalness < 100);
  assert.ok(rows[10].evidence.includes('AI cliché'));
  assert.ok(Audit.CSV.parse('Name,Email\r\n"unfinished,foo').errors.length);
});

test('only eligible contacts in campaigns and isolated quarantine',()=>{
  for (const platform of Object.keys(Router.platforms)) {
    const file=Audit.buildExport(rows,'instantly',false,platform);
    const {csv, rows:n}=Audit.checkedCSV(Audit.CSV,file);
    assert.equal(n,2,platform);
    assert.equal(csv.charCodeAt(0),0xFEFF);
    assert.ok(!/optout\.example|wind\.example|cove\.example/.test(csv));
    if (platform === 'expandi') assert.equal(file.headers[0],'profile_link');
    if (platform === 'heyreach') assert.equal(file.headers[0],'profileUrl');
  }
  for(const provider of Shield.rules.providerNames.slice(0,2)) {
    assert.equal(Audit.buildExport(rows,'instantly',false,'instantly',provider).data.length,1);
  }
  const quarantine=Audit.buildExport(rows,'quarantine',false);
  assert.deepEqual(quarantine.data.map(r=>r[0]),['sam@cove.example','support@wind.example','name@expired.example']);
  assert.ok(rows[2].catchScore >= 50);
  for(const type of ['clay','review','quarantine']) assert.ok(!Audit.checkedCSV(Audit.CSV,Audit.buildExport(rows,type,true)).csv.includes('optout.example'));
});

test('strict DMARC, domain-only DNS, pacing boundary and catch-all attribution',async()=>{
  for(const [p,strict] of [['reject',true],['quarantine',true],['none',false],['reject; pct=50',false],['reject; p=none',false]]) {
    const result=await Audit.auditDomain('sender.example',{lookup:async(name,type)=>{
      assert.ok(['sender.example','_dmarc.sender.example'].includes(name));
      return {status:'ok',records:[type==='MX'?'10 mail.example':name.startsWith('_')?'v=DMARC1; p='+p:'v=spf1 -all']};
    }});
    assert.equal(result.dmarc.strict,strict);
  }
  assert.equal(Shield.bounceHold(1.99),false);
  assert.equal(Shield.bounceHold(2),true);
  assert.equal(Shield.bounceHold(null),false);
  const model=Shield.simulate([rows[0],rows[2]],[rows[0]],{rawDaily:1,cleanDaily:1,catchRate:20});
  assert.equal(model.raw.catchDay,2);
  assert.equal(model.clean.days.length,7);
  assert.equal(model.clean.firstHold,null);
  assert.equal(Shield.simulate([rows[9],rows[2]],[],{rawDaily:1,cleanDaily:0}).raw.catchDay,null);
});

test('conflicting duplicate records never bypass quarantine or hard failure',()=>{
  const input = inputs[0];
  const withStatus = status => input.map((value,i)=>i===5?status:value);
  for (const flag of ['Invalid','Catch-all']) {
    const result = audit([input,withStatus(flag)]);
    assert.equal(Audit.buildExport(result,'instantly',false).data.length,0);
  }
  assert.equal(Shield.importedMX('0 .').status,'null');
});

test('copy and fallback safety, anonymous client cards',()=>{
  const text='Hi {{firstName}}, buy now <img src="https://attacker.example/t" width="1" height="1">';
  assert.equal(Spam.analyzeCopy(text).pixel,true);
  assert.ok(Spam.analyzeCopy('word '.repeat(90)).signals.includes('90 words or more'));
  assert.ok(Spam.makeSpintax(text).value.startsWith('{Hi|Hey|Hello} {{firstName}},'));
  assert.equal(Shield.renderVariables('Hi {{firstName|there}}',()=>''),'Hi there');
  assert.ok(Shield.renderVariables('{{firstName|}}',()=> 'Alice').includes('{{'));
  const selected=rows.filter(r=>r.status==='Ready');
  const data = Proof.flight({id:'CL-FP-1234',date:'2026',total:rows.length,selected,platform:'Instantly'});
  const html = Proof.cardHTML(data,true);
  assert.ok(html.includes('a***@drift.example · VP Sales'));
  assert.ok(html.includes('Approve Campaign Launch'));
  assert.ok(!html.includes('ana@drift.example') && !html.includes('Анна') && !html.includes(link));
  assert.ok(!Proof.cardHTML({...data,canApprove:false},true).includes('Approve Campaign Launch'));
  assert.ok(!Proof.passLines(data).join('').includes('@'));
  const receipt = Proof.approvalReceipt(Proof.passLines(data).join('\n'),'Demo\nApprover','2026-12-17T00:00:00Z');
  assert.match(receipt,/CL-FP-1234/);
  assert.match(receipt,/Approved by Demo Approver on 2026-12-17/);
  assert.equal(Proof.approvalReceipt('summary','   ','2026'), '');
  assert.ok(html.includes('CL-FP-1234-approval.txt'));
  assert.ok(html.includes(Proof.approvalReceipt.toString()));
});

test('cooperative import preserves cross-batch conflicts and whole-file results',()=>{
  const input = Array.from({length: 300},(_,i)=>['a'+i+'@site.example','Ada','Team','valid']);
  input.push(['a0@site.example','Ada','Team','Invalid']);
  const args = [input,Audit.detect(['Email','First Name','Company','Email Status']),{cap:2},Audit.suppression([])];
  const steps = Audit.auditSteps(...args);
  assert.equal(steps.next().value,128);
  assert.equal(steps.next().value,256);
  const result = steps.next();
  assert.ok(result.done);
  assert.equal(result.value[0].status,'Excluded');
  assert.equal(result.value.filter(row=>row.status==='Ready').length,2);
  assert.deepEqual(result.value,Audit.run(...args));
});

test('50,000 rows parse, audit and export locally',()=>{
  const table=[['Email','First Name','Company Name'],...Array.from({length:50000},(_,i)=>['lead'+i+'@d'+i+'.example','Ana','Team '+i])];
  const {data,errors}=Audit.CSV.parse(Audit.CSV.unparse(table,{quotes:true}));
  assert.deepEqual(errors,[]);
  const run=Audit.run(data.slice(1),Audit.detect(data[0]),{cap:1},Audit.suppression([]));
  assert.equal(run.length,50000);
  assert.equal(Shield.impact(run,3,0.01).ready,50000);
  assert.equal(Audit.checkedCSV(Audit.CSV,Audit.buildExport(run,'instantly',false)).rows,50000);
});
