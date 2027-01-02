// Run in the CyberLead_Product root. Only synthetic fixtures. No production services.
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {Resolver} from 'node:dns/promises';
import vm from 'node:vm';
import {isDeepStrictEqual as equal} from 'node:util';
import assert from 'node:assert/strict';
import { table, control } from './consentCases.js';
globalThis.fetch=async()=>{throw Error('Network disabled')};
let requests=0;
Resolver.prototype.resolveMx=async name=>{
 requests++;
 if(name==='timeout.example') throw Object.assign(Error('timeout'),{code:'ETIMEOUT'});
 if(name==='null.example') return [{priority:0,exchange:'.'}];
 return [{priority:1,exchange:'aspmx.l.google.com'}];
};
Resolver.prototype.resolveTxt=async()=>[];
const src=f=>import(pathToFileURL(resolve(f)).href);
const Audit=await src('core/auditorEngine.js'), Shield=await src('core/complianceShield.js'), SpamShield=await src('core/spamShield.js');
const {platforms,buildExport,checkedCSV}=await src('core/platformAdapter.js');
const {auditCSV,command}=await src('netlify/lib/bot-engine.js');
const Proof=await src('core/proof.js');
const {CSV,detect,run,suppression,mxResult}=Audit;
const QA=vm.runInNewContext(readFileSync('qa.js','utf8')+'\nLaunchQA',{Audit,URL,TextEncoder,Blob,Shield,SpamShield});
delete process.env.CYBERLEAD_BOT_SUPPRESSION;
let good=0,fail=0;
function check(label,actual,want){
 if(equal(actual,want)) good++;
 else {fail++; console.log('DIFF',label,JSON.stringify(actual),'expected',JSON.stringify(want))}
}
const opt={normalize:true,cleanFirst:true,cleanCompany:true,cap:1,now:Date.UTC(2026,11,1)};
const H=['Email','First Name','Company Name','Email Status','Last Name','LinkedIn URL','Website','Opener','source_url','Contact ID','Domain Status','MX Host','Job Title'];
const one=(i,changes={})=>Object.assign(['anna@co'+i+'.example','ANNA','Team "'+i+'", GmbH','valid','Müller','https://www.linkedin.com/in/x'+i+'?v=3&a=b','','','','id'+i,'valid','','CEO'],changes);
const audit=(data,opts={},stop=[],headers=H)=>run(data,detect(headers),{...opt,...opts},suppression(stop));
const exportAs=(rows,p='instantly',kind='instantly')=>checkedCSV(CSV,buildExport(rows,kind,true,p)).csv;
const read=csv=>CSV.parse(csv,{delimiter:','}).data;
const recheck=csv=>{const [h,...d]=read(csv);return audit(d,{},[],h)};
const statuses=rows=>rows.map(x=>x.status);
const ready='Ready',review='Manual Review',excluded='Excluded';
for(const delimiter of [',',';','\t','|']){
 const cells=[['Name','Link','Note'],...Array.from({length:500},(_,i)=>['Аня “Müller” '+i,'https://co.example/?x=1&y=2','a,\r\nb; "c"\t|'])];
 const parsed=CSV.parse('\ufeff'+CSV.unparse(cells,{delimiter}));
 check('round trip '+delimiter,equal(parsed.data,cells)&&!parsed.errors.length,true);
}
check('bad quotes',CSV.parse('A,B\nx,"broken').errors.length>0,true);
const blocked=['do_not_mail','spamtrap','abuse','disposable','unsubscribed','opt_out'];
for(const s of [...blocked,'invalid','undeliverable','hard_bounce','bounced','mailbox not found'])check(s,audit([one(1,{3:s})])[0].status,excluded);
for(const s of ['catch-all','accept_all','catch all'])check(s,audit([one(1,{3:s})])[0].status,review);
for(const label of ['Unsubscribed','Do Not Contact','Opt Out'])check(label,audit([[...one(1),'true']],{},[],[...H,label])[0].status,excluded);
check('conflicting mapped statuses',audit([[...one(1),'invalid']],{},[],[...H,'Verification'])[0].status,excluded);
check('two email status columns',audit([[...one(1),'invalid']],{},[],[...H,'Email Status'])[0].status,excluded);
check('strict suppression',statuses(audit([one(1),one(2),one(3,{6:'https://www.ex.example/path'})],{},['ANNA@co1.example','@co2.example','ex.example'])),[excluded,excluded,excluded]);
for(const addr of ['bad','mary@gmial.com','mary@co.con','mary@mailinator.com','mary@gmail.com','mar..y@corp.example'])check(addr,audit([one(1,{0:addr})])[0].status,excluded);
check('role',audit([one(1,{0:'info+test@co.example'})])[0].status,review);
check('same mail invalid',statuses(audit([one(1),one(1,{3:'invalid'})])),[excluded,excluded]);
check('same domain dead',statuses(audit([one(1,{10:'dead'}),one(2,{0:'b@co1.example'})])),[excluded,excluded]);
check('catch propagation',statuses(audit([one(1,{3:'catch-all'}),one(2,{0:'b@co1.example'})])),[review,review]);
check('same organization',statuses(audit([one(1,{12:'Sales'}),one(2,{0:'b@co1.example',12:'Founder'})])),[review,ready]);
check('linkedin params',statuses(audit([one(1),one(2,{5:'https://linkedin.com/in/x1'})])),[ready,excluded]);
check('forced MX',audit([one(1)],{mxApplied:true})[0].status,review);
check('catch after review reload',recheck(exportAs(audit([one(1,{3:'catch-all'})]),'instantly','review'))[0].status,review);
const plus='+anna@co1.example';
check('export identity',read(exportAs(audit([one(1,{0:plus})])))[1][0],plus);
const seeded=one(1,{7:'A short message.',8:'https://example.org/page'});
for(const p of Object.keys(platforms))check('opener remap '+p,detect(read(exportAs(audit([seeded]),p))[0]).opener>=0,true);
for(const bad of ['As an AI',"I couldn't access the website.",'I couldn’t access the website.','404: Page not found','{{broken','Error 403','<img width="1" height="1">','word '.repeat(90)])check('opener '+bad.slice(0,32),audit([one(1,{7:bad,8:'https://example.org/page'})])[0].status,review);
check('missing source',audit([one(1,{7:'A message'})])[0].status,review);
check('89 original words',SpamShield.analyzeCopy('word '.repeat(89)).signals.length,0);
const spin=SpamShield.makeSpintax('word '.repeat(89)).value.replace('{Hi|Hey|Hello} {{firstName}}','Hi Anna');
console.log('spintax rendered words',SpamShield.analyzeCopy(spin).words);
check('spintax <90',SpamShield.analyzeCopy(spin).words<90,true);
const base=QA.snapshot(audit([seeded,one(2)]),suppression([]));
const diff=d=>QA.compare(base,d,detect(H));
check('missing personalization',diff([one(1)])[0].issues.includes('Personalization missing'),true);
check('email changed',diff([one(1,{0:'b@co1.example'})])[0].issues.includes('Email changed'),true);
console.log('baseline 2 => 1',diff([seeded]),'baseline duplicate ID',diff([seeded,one(2,{9:'id1'})]));
const out=QA.dryRun('Hi {{firstName}} {{unmapped|friend}}',audit([seeded])[0],H,seeded);
check('dry run',out.text,'Hi Anna friend');
check('ROI',Audit.estimateClay(4,3,0.5,2).roi,200);
check('zero cost ROI',Audit.estimateClay(4,3,0.5,0).roi,null);
check('bounce hold',[null,1.99,2,2.1].map(Shield.bounceHold),[false,false,true,true]);
check('warmup pause',SpamShield.warmupReadiness({activeDays:30,pauseDays:14,lastDaily:20,target:25,maxBounce:0}).limit,0);
for(const [value,want] of [['0 .','null'],['0 mx.mail.protection.outlook.com.','Microsoft 365 / EOP'],['10 aspmx.l.google.com.','Google Workspace'],['10 example.org.','Other'],['','missing']]){
 const result=mxResult({status:'ok',records:value?[value]:[]});check('mx '+value,result.provider||result.status,want);
}
for(const [spf,dmarc,want] of [['a -all','reject','ok'],['~all','none','warning'],['+all','reject','warning'],['-all','quarantine; pct=50','warning'],['-all','reject; p=none','warning']]){
 const r=await Audit.auditDomain('co.example',{lookup:async(n,t)=>({status:'ok',records:[t==='MX'?'10 mx.example':n.startsWith('_dmarc.')?'v=DMARC1; p='+dmarc:'v=spf1 '+spf]})});
 check('policy '+spf+dmarc,r.verdict,want);
}
check('dns timeout', (await Audit.auditDomain('co.example',{lookup:async()=>{throw Error('timeout')}})).verdict,'warning');
const batch=(n,overrides={})=>CSV.unparse([H,...Array.from({length:n},(_,i)=>one(i,overrides))]);
const bot=await auditCSV(batch(100),'Free');
check('100 free',read(bot.files[0].bytes.toString()).length,101);
let refused=false;
try{await auditCSV(batch(101),'Free')}catch(e){refused=e.message.includes('100 rows')}
check('101 free',refused,true);
check('dns command',command('/dns co.example').name,'dns');
requests=0;
const many=await auditCSV(batch(501),'Pro');
console.log('MX calls',requests,many.summary);
check('bot verified batch only',read(many.files[0].bytes.toString()).length-1,500);
for(const [name,row] of [['timeout',one(1,{0:'anna@timeout.example'})],['nullMX',one(1,{0:'anna@null.example'})],['opt out',one(1,{3:'do_not_mail'})]]){
 const reply=await auditCSV(CSV.unparse([H,row]),'Free');
 check('bot '+name+' campaign files',reply.files.length,0);
}
const types=['valid','invalid','do_not_mail','spamtrap','abuse','catch-all','risky','unknown','suppressed','role'];
const data=Array.from({length:50000},(_,i)=>one(i,{3:i%10<8?types[i%10]:'valid',0:(i%10===9?'sales':'anna')+'@co'+i+'.example'}));
const stops=data.filter((_,i)=>i%10===8).map(r=>r[0]);
const parsed=CSV.parse('\ufeff'+CSV.unparse([H,...data]));
check('50k input',parsed.data.length,50001);
check('50k roundtrip',equal(parsed.data.slice(1),data),true);
const start=performance.now();
const rows=audit(parsed.data.slice(1),{},stops);
console.log('50k engine ms',Math.round(performance.now()-start));
console.log('50k segmentation',Object.fromEntries(types.map((t,i)=>[t,rows[i].status])));
const accepted=rows.filter(r=>r.status===ready);
const ids=accepted.map(r=>r.index);
console.log('Ready',accepted.length,'Review',rows.filter(x=>x.status===review).length,'Excluded',rows.filter(x=>x.status===excluded).length);
for(const p of Object.keys(platforms)){
 const output=read(exportAs(rows,p)).slice(1);
 const indexes=output.map(r=>Number(r[0].match(/(?:@co|\/in\/x)(\d+)/)[1]));
 check('all & only Ready '+p,equal(ids,indexes),true);
 check('no suppression '+p,indexes.some(i=>i%10===8),false);
 console.log(p,output.length,'hard stop statuses',indexes.filter(i=>[2,3,4].includes(i%10)).length);
}
for(const k of ['clay','review','quarantine'])console.log(k,read(exportAs(rows,'instantly',k)).length-1);
const projection=Shield.simulate(rows,accepted,{rawDaily:30,cleanDaily:20});
check('7-day sending',projection.clean.days.reduce((n,d)=>n+d.sends,0),140);
const pass=Proof.flight({id:'CL-FP-TEST',date:'sample',total:rows.length,selected:accepted,platform:'Instantly',sample:accepted.slice(0,5)});
check('card count',Object.values(pass.routes).reduce((a,b)=>a+b,0),accepted.length);
check('masked',Proof.cardHTML(pass,true).includes(accepted[0].data.email),false);
// Exercise the actual suppression reader and table validation, with a minimal in-memory view.
const app=readFileSync('app.js','utf8');
const extract=name=>{
 const start=app.search(new RegExp('(?:async )?function '+name+'\\('));
 if(start<0) throw Error(name);
 return app.slice(start,app.indexOf('\n}',start)+2);
};
const state={};const noop=()=>{};
const view=vm.runInNewContext(['importSuppression','leadTable','campaignPlan'].map(extract).join('\n')+
 '\n;({importSuppression,leadTable,campaignPlan})',{state,stopJob:0,Audit,csvEngine:CSV,byId:()=>({}),suppressionInput:{},
 status:noop,format:String,persistSuppression:noop,renderWorkspaceState:noop,updateExportButtons:noop,MAX_ROWS:50000,
 campaignRows:()=>({length:160}),plannerInputs:[4,25,3].map(valueAsNumber=>({valueAsNumber,validity:{valid:true}}))});
check('planner 160 x 3 / 100',view.campaignPlan().days,5);
check('50k UI cap',view.leadTable(parsed).records.length,50000);
for(const table of [[['a','b'],['1']], [...parsed.data,one(50000)]]){
 let error=false;try{view.leadTable({data:table,errors:[]})}catch{error=true}
 check('table rejected',error,true);
}
for(const title of ['Domain','Company Domain','Website / Domain']){
 await view.importSuppression({name:'fixture.csv',text:async()=>'Email,'+title+'\r\nalex@co1.example,co1.example'});
 check('suppression domain '+title,audit([one(1)],{},state.importedStop)[0].status,excluded);
}
await view.importSuppression({name:'fixture.csv',text:async()=>'Email,Domain\r\n"missing,co1.example'});
check('broken quotes stop',state.stopError,true);
await view.importSuppression({name:'fixture.csv',text:async()=>'Name,Email\r\nanna@co1.example'});
check('shifted suppression columns stop',state.stopError,true);
const withDkim=async value=>Audit.auditDomain('co.example',{selectors:['s1'],lookup:async(n,t)=>({status:'ok',records:t==='MX'?['10 mx.example']:n.startsWith('_dmarc.')?[['v=DMARC1; ','p=reject']]:n.startsWith('s1.')?value:['v=spf1 mx -all']})});
check('DKIM empty',(await withDkim(['v=DKIM1; p='])).verdict,'warning');
check('DKIM absent',(await withDkim([])).verdict,'warning');
check('DKIM field present',(await withDkim([['v=DKIM1; ','p=QUJDRA==']])).dkim[0].status,'published');
const pilot={ready:1,dns:{verdict:'ok'},copy:SpamShield.analyzeCopy('Hi Anna, happy to talk.'),warmup:{limit:10},target:10,seeds:['inbox','inbox','inbox']};
check('pilot',SpamShield.launchReadiness(pilot).approved,true);
check('pilot spam',SpamShield.launchReadiness({...pilot,seeds:['spam','inbox','inbox']}).approved,false);
const html=readFileSync('auditor/index.html','utf8');
const scripts=['app.js','workspace.js','auditor/pro.js','auditor/v25.js','auditor/shell.js'].map(p=>readFileSync(p,'utf8')).join('\n');
const domIds=Array.from(html.matchAll(/\sid="([^"]+)"/g),m=>m[1]);
const refs=new Set(Array.from(scripts.matchAll(/\bbyId\('([^']+)'\)/g),m=>m[1]));
console.log('DOM IDs',domIds.length,'unique',new Set(domIds).size,'static references',refs.size,'unresolved',[...refs].filter(k=>!domIds.includes(k)));
// Instantiate Netlify handlers with in-memory Blobs, test-only env, fake Telegram/Slack transports.
import {registerHooks} from 'node:module';
import {createHmac,randomBytes} from 'node:crypto';
const licenseFixture='CL-PRO-'+randomBytes(13).toString('hex');
const memory=new Map();
globalThis.fixtureStore={
 get:async k=>memory.get(k),
 getWithMetadata:async k=>memory.has(k)?{data:memory.get(k),etag:'1'}:null,
 set:async(k,v,opts)=>{if(opts?.onlyIfNew&&memory.has(k))return {modified:false};memory.set(k,v);return {modified:true}},
 setJSON:async(k,v)=>{memory.set(k,v);return {modified:true}}
};
registerHooks({resolve(id,ctx,next){if(id==='@netlify/blobs')return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent('export const getStore=()=>globalThis.fixtureStore,connectLambda=()=>{}')};return next(id,ctx)}});
Object.assign(process.env,{TELEGRAM_BOT_TOKEN:'dummy',TELEGRAM_WEBHOOK_SECRET:'fixture',ADMIN_CHAT_ID:'144',SLACK_SIGNING_SECRET:'fixture',SLACK_BOT_TOKEN:'dummy',CYBERLEAD_PRO_KEYS:licenseFixture,CYBERLEAD_AGENCY_KEYS:''});
const tg=await src('netlify/functions/telegram.js'),slack=await src('netlify/functions/slack.js'),bg=await src('netlify/functions/slack-files-background.js');
const messages=[],uploads=[];
let example=CSV.unparse([H,one(1),one(2,{3:'do_not_mail'}),one(3,{3:'invalid'})]);
globalThis.fetch=async(url,opts={})=>{
 const method=new URL(url).pathname.split('/').pop();
 if(method==='fixture.csv')return new Response(example);
 if(method==='sendMessage')messages.push(JSON.parse(opts.body).text);
 if(method==='sendDocument')uploads.push(await opts.body.get('document').text());
 if(method==='upload')uploads.push(opts.body.toString());
 const file={name:'fixture.csv',id:'F1',user:'U1',url_private:'https://files.slack.com/fixture.csv'};
 return Response.json({ok:true,result:{file_path:'fixture.csv'},file,upload_url:'https://files.slack.com/upload',file_id:'F2'});
};
const tgCall=(id,text,document)=>tg.handler({httpMethod:'POST',headers:{'x-telegram-bot-api-secret-token':'fixture'},body:JSON.stringify({update_id:id,message:{text,document,chat:{id:11,type:'private'},from:{id:11}}})});
const signed=(body,type)=>{
 const timestamp=String(Math.floor(Date.now()/1000));
 const signature='v0='+createHmac('sha256','fixture').update('v0:'+timestamp+':'+body).digest('hex');
 return {httpMethod:'POST',body,headers:{'content-type':type,'x-slack-request-timestamp':timestamp,'x-slack-signature':signature}};
};
const slash=async(text,id)=>JSON.parse((await slack.handler(signed(new URLSearchParams({trigger_id:String(id),user_id:'U1',team_id:'T1',command:'/cyberlead',text}).toString(),'application/x-www-form-urlencoded'))).body);
check('tg start',(await tgCall(1,'/start')).statusCode,200);
check('slack help',(await slash('help',1)).response_type,'ephemeral');
check('slack dns',(await slash('dns co.example',2)).response_type,'in_channel');
for(let i=1;i<=4;i++){
 await tgCall(10+i,'/check Hi Anna');
 check('tg daily '+i,messages.at(-1)?.includes('Free limit reached'),i===4);
 check('slack daily '+i,(await slash('check Hi Anna',10+i)).text.includes('Free limit reached'),i===4);
}
await tgCall(20,'',{file_name:'fixture.csv',file_id:'file',file_size:200});
check('tg files',uploads.length,2);
check('tg opt-out absent',uploads.some(x=>x.includes('anna@co2.example')),false);
uploads.length=0;
const evt=signed(JSON.stringify({team_id:'T1',type:'event_callback',event_id:'EV1',event:{type:'message',channel_type:'im',channel:'D1',user:'U1',files:[{id:'F1'}]}}),'application/json');
await bg.handler(evt);
check('slack files',uploads.length,2);
check('slack opt-out absent',uploads.some(x=>x.includes('anna@co2.example')),false);
await bg.handler(evt);
check('redelivery',uploads.length,2);
example=CSV.unparse(table);
for(const name of ['Telegram','Slack']) {
 uploads.length=0;
 if (name==='Telegram') await tgCall(21,'',{file_name:'fixture.csv',file_id:'consent',file_size:example.length});
 else await bg.handler(signed(evt.body.replace('EV1','EV2'),'application/json'));
 assert.equal(uploads.length,2,name);
 for(const csv of uploads) assert.deepEqual(CSV.parse(csv).data.slice(1).map(r=>r[0]),[control[0]],name);
 console.log(name,'consent regression passed in both CSV uploads');
}
check('slack pro activation',(await slash('auth '+licenseFixture,30)).text.includes('Pro activated'),true);
const paid=await slash('check Hi Anna',31);
check('slack paid text',paid.text.includes('Spam risk')&&!paid.text.includes('Verified by'),true);
await tgCall(30,'/auth '+licenseFixture);await tgCall(31,'/check Hi Anna');
check('tg paid text',messages.at(-1).includes('Spam risk')&&!messages.at(-1).includes('Verified by'),true);
const {account}=await src('netlify/lib/bot-access.js');
for(const channel of ['tg','slack']){
  const user=id=>account({},channel,'fixture-client',id);
  process.env.CYBERLEAD_PRO_KEYS='CL-PRO-short';
  assert.equal(await user(1).activate('CL-PRO-short'),'No licenses configured.');
  process.env.CYBERLEAD_PRO_KEYS=licenseFixture;
  assert.equal(await user(1).tier(),'Free');
  for(let id=1;id<=8;id++) assert.equal(await user(id).activate('invalid'),'Invalid license key.');
  assert.match(await user(9).activate(licenseFixture),/Too many attempts/);
  assert.equal(await user(10).tier(),'Free');
  const other=id=>account({},channel,'fixture-other',id);
  assert.match(await other(10).activate(licenseFixture),/Pro activated/);
  assert.equal(await other(11).tier(),'Pro');
  process.env.CYBERLEAD_PRO_KEYS=licenseFixture+'A';
  assert.equal(await other(12).tier(),'Free');
  process.env.CYBERLEAD_PRO_KEYS=licenseFixture;
}
console.log('Bot key length, activation, isolation, throttling, persistence and revocation passed');
const dom={};
const sample=vm.runInNewContext(app.slice(app.indexOf('const SAMPLE_HEADERS'),app.indexOf('const state ='))+'\n'+extract('loadSample')+'\nloadSample(false)',{parseLeadCSV:csv=>{dom.sample=csv},csvEngine:CSV});
const demo=view.leadTable(CSV.parse(dom.sample));
check('sample 25',demo.records.length,25);
const demoRows=audit(demo.records,{},[],demo.headers);
console.log('Demo counts',Object.fromEntries([ready,review,excluded].map(k=>[k,demoRows.filter(x=>x.status===k).length])));
const clayData=audit([one(1,{6:'co1.example'}),one(2,{0:'b@co1.example',6:'co1.example'})]);
const fields={'company-only':{checked:true}};
const render=vm.runInNewContext(extract('renderClaygent')+'\nrenderClaygent',{state:{input:{mapping:detect(H)},rows:clayData},Audit,byId:key=>fields[key]??={},format:String,status:noop,exportsPaused:()=>false,proTools:()=>true,claySchema:{}});
render();
const clayOut=buildExport(clayData,'clay',true);
check('claygent eligible count',parseInt(fields['claygent-count'].textContent),clayOut.data.length);
check('prompt without email',fields['claygent-output'].value.includes('@'),false);
check('company-only privacy',buildExport(audit([one(1,{3:'catch-all',6:'co1.example'})]),'clay',true).data[0].slice(0,3),['','','']);
const clay=await src('netlify/functions/clay-webhook.js');
process.env.CLAY_PREVIEW_ACCESS_KEY='fixture'.repeat(4);
const input={httpMethod:'POST',headers:{'x-preview-access':process.env.CLAY_PREVIEW_ACCESS_KEY},body:JSON.stringify({lead:{Email:'anna@co.example'},url:'https://api.clay.com/v3/sources/webhook/test-only',token:'',key:'1'.repeat(64)})};
globalThis.fetch=async()=>new Response('',{status:200});
check('clay success',(await clay.handler(input)).statusCode,200);
globalThis.fetch=async()=>new Response('',{status:429});
check('clay throttled',(await clay.handler(input)).statusCode,429);
globalThis.fetch=async()=>{throw Error('offline')};
check('clay offline',(await clay.handler(input)).statusCode,502);
console.log('Checks matched',good,'differences vs conservative expectations',fail);
if (fail || good !== 145) process.exitCode = 1;
