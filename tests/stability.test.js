import test from 'node:test';
import assert from 'node:assert/strict';
import { Resolver } from 'node:dns/promises';
import { CSV, detect, run, campaignSuppression, readSuppression } from '../core/auditorEngine.js';
import { buildExport, checkedCSV } from '../core/platformAdapter.js';
import { flightScore, preExportGuard } from '../core/complianceShield.js';
import { auditCSV } from '../netlify/lib/bot-engine.js';

const headers = ['Email', 'First Name', 'Company', 'Email Status'];
const row = (i, status) => ['person' + i + '@team' + i + '.example', 'Anna', 'Test Labs', status];
const audit = (records, names = headers, stop = campaignSuppression(), strictVerification = true) =>
  run(records, detect(names), {strictVerification}, stop);
const platforms = ['instantly', 'smartlead'];
const bad = ['invalid', 'undeliverable', 'hard_bounce', 'do_not_mail', 'spamtrap', 'abuse',
  'disposable', 'unsubscribed', 'opt_out'];
const review = ['risky', 'unknown', 'catch_all', ''];
const parse = csv => {
  const { data, errors } = CSV.parse(csv);
  assert.deepEqual(errors, []);
  return data;
};

test('v3.1 vendor headers, conflicts and strict empty verification', () => {
  for (const vendor of ['Apollo.io','Prospeo','ZeroBounce','NeverBounce','Hunter.io','Snov.io']) {
    const names = [...headers, vendor + ' Email Status'];
    const values = [...bad, ...review.slice(0,3)].map((s,i) =>
      [...row(i, 'valid'), '  ' + s.toUpperCase().replaceAll('_',' - ') + '  ']);
    const mapping = detect(names);
    mapping.verification = -1;
    const rows = run(values, mapping, {strictVerification:true}, campaignSuppression());
    assert.deepEqual(rows.map(r => r.status), [...bad.map(()=>'Excluded'), ...review.slice(0,3).map(()=>'Manual Review')], vendor);
  }
  for (const name of ['Status (ZeroBounce)', 'ZB Sub Status', 'Email Status', 'Email 1 Status']) {
    assert.equal(audit([[...row(1,'valid'),'do not mail']],[...headers,name])[0].status,'Excluded',name);
  }
  for (const name of ['Do Not Contact','Email Opt Out','Unsubscribed','Is Disposable','Is Spamtrap']) {
    const rows = audit([[...row(1,'valid'),'yes'],[...row(2,'verified'),'false']],[...headers,name]);
    assert.deepEqual(rows.map(r=>r.status),['Excluded','Ready']);
  }
  assert.equal(audit([row(0,'')],headers.slice(0,3))[0].status,'Manual Review');
  assert.equal(audit([row(0,'')],headers,undefined,false)[0].status,'Manual Review');
  assert.equal(audit([row(0,'unknown')],headers,undefined,false)[0].status,'Manual Review');
  assert.equal(audit([row(0,'valid | opted out')])[0].status,'Excluded');
});

test('v3.1 suppression and adverse evidence take precedence over good copies', () => {
  const csv = 'Email,Company Domain,Website / Domain\r\nperson1@team1.example,team2.example,https://www.team3.example/about';
  const stop = campaignSuppression(readSuppression(csv,'suppression.csv'));
  const rows = audit([1,2,3,4].map(i=>row(i,'valid')),headers,stop);
  assert.deepEqual(rows.map(r=>r.status),['Excluded','Excluded','Excluded','Ready']);
  assert.throws(()=>readSuppression('Name,Email\nbroken','stop.csv'));
  assert.throws(()=>readSuppression('Email,Domain\nx@ok.example,not-a-domain','stop.csv'));
  for (const reason of [...bad, ...review]) {
    const records = [row(5,'valid'),row(5,reason)];
    for (const list of [records, records.toReversed()]) assert(!audit(list).some(r=>r.status==='Ready'),reason);
  }
  const byId = audit([[...row(1,'valid'),'abc'],[...row(2,'valid'),'abc']],[...headers,'Contact ID'],stop);
  assert(!byId.some(r=>r.status==='Ready'));
  assert.equal(audit([['a@mailinator.com','Ava','Team','verified']])[0].status,'Excluded');
});

test('v3.1 no rounded perfect scores and no campaign promotion by just changing status', () => {
  assert.deepEqual([flightScore(0,0),flightScore(1,3),flightScore(49999,50000),flightScore(50000,50000)],[0,33,99,100]);
  const contacts = audit([...bad,...review,'valid'].map((value,i)=>row(i,value)));
  for (const r of contacts) r.status = 'Ready';
  const valid = contacts.at(-1);
  assert(preExportGuard(valid));
  for (const platform of platforms) {
    assert.equal(buildExport(contacts,'instantly',false,platform).data.length,1);
    const stop = campaignSuppression([valid.data.email]);
    assert.equal(buildExport(contacts,'instantly',false,platform,'',stop).data.length,0);
  }
  valid.data.verification = 'do_not_mail';
  assert(!preExportGuard(valid));
});

test('v3.1 both bot formats require verified status, live MX and shared + server suppressions', async t => {
  const old = process.env.CYBERLEAD_BOT_SUPPRESSION;
  t.after(()=>{if(old===undefined) delete process.env.CYBERLEAD_BOT_SUPPRESSION;
    else process.env.CYBERLEAD_BOT_SUPPRESSION=old;});
  process.env.CYBERLEAD_BOT_SUPPRESSION='person1@team1.example, team2.example';
  const asked = [];
  t.mock.method(Resolver.prototype,'resolveMx',async host=>{
    asked.push(host);
    if (host==='team4.example') throw Error('timeout');
    return [{priority:10,exchange:'aspmx.l.google.com'}];
  });
  const records = [row(1,'valid'),row(2,'valid'),row(3,'valid'),row(4,'valid'),row(5,''),row(6,'unknown'),
    row(7,'spamtrap'),['bob@mailinator.com','Bob','Team','valid']];
  const result = await auditCSV(CSV.unparse([headers,...records]),'Free');
  assert.deepEqual(asked.sort(),['team3.example','team4.example']);
  assert.equal(result.files.length,2);
  for (const file of result.files) assert.deepEqual(parse(file.bytes.toString()).slice(1).map(line=>line[0]),[row(3,'valid')[0]]);
  assert.match(result.summary,/Ready 1 \| Review 3 \| Excluded 4/);
});

test('v3.1 stress: 50,000 known rows, exact allowlist, two campaign round trips and review reload', () => {
  // Twenty equal groups. Four good, nine blocked, four uncertain, one explicit
  // suppression, one role mailbox, one positive email with a separate opt-out.
  const statuses = ['valid','verified','deliverable','valid',...bad,...review,'valid','valid','verified'];
  const stop = [], expected = [];
  const names = [...headers,'Opt Out'];
  const input = Array.from({length:50000},(_,i)=>{
    const group=i%20;
    const cells = row(i,statuses[group]);
    if (group<4) expected.push(cells[0]);
    if (group===17) stop.push(cells[0]);
    if (group===18) cells[0]='sales@team'+i+'.example';
    return [...cells, group===19?'1':'0'];
  });
  const [head,...records] = parse('\uFEFF'+CSV.unparse([names,...input]));
  const rows = audit(records, head, campaignSuppression(stop));
  assert.deepEqual(['Ready','Manual Review','Excluded'].map(s=>rows.filter(r=>r.status===s).length),[10000,12500,27500]);
  for (const platform of platforms) {
    const file = checkedCSV(CSV,buildExport(rows,'instantly',false,platform));
    const [names,...safe] = parse(file.csv);
    assert.deepEqual(safe.map(r=>r[0]),expected);
    const second = audit(safe,names);
    assert.deepEqual(buildExport(second,'instantly',false,platform).data.map(r=>r[0]),expected);
  }
  for (const kind of ['review','quarantine']) {
    const [names,...held] = parse(checkedCSV(CSV,buildExport(rows,kind,false)).csv);
    const second = audit(held,names,undefined,false);
    for(const platform of platforms) assert.equal(buildExport(second,'instantly',false,platform).data.length,0);
  }
});
