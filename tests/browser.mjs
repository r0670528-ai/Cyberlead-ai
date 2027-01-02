// Run with a local Playwright installation. No browser traffic may leave loopback.
import { readFileSync } from 'node:fs';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import assert from 'node:assert/strict';
import { CSV } from '../core/auditorEngine.js';
import { agencyFlow } from './agency-flow.mjs';
import { table, control } from './consentCases.js';

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const key = 'CL-PRO-' + randomBytes(24).toString('hex');
process.env.CYBERLEAD_WEB_PRO_KEYS = key;
process.env.CYBERLEAD_PREVIEW_PORT = '0';
const { server } = await import('../preview-server.js');
if (!server.listening) await once(server,'listening');
const root = 'http://127.0.0.1:' + server.address().port;
const hud = process.env.CYBERLEAD_HUD_PATH;
const fixture = [
  'Email,First Name,Company,Email Status,Unsubscribed from all email,HasOptedOfEmail,Email 2,Email 2 Status,ZeroBounce Status,Website',
  'ok@control.example,Abby,Control,valid,FALSE,FALSE,,,valid,target.example',
  'opt@bad.example,Abby,Opt,valid,TRUE,,,,,bad.example',
  'crm@bad.example,Abby,CRM,valid,,TRUE,,,,bad.example',
  'first@review.example,Abby,Review,,,,other@second.example,verified,,review.example',
  'role@bad.example,Abby,Role,valid,,,,,do_not_mail - role_based,bad.example',
  'trap@bad.example,Abby,Trap,valid,,,,,spamtrap,bad.example',
].join('\r\n');
const batch = n => ['Email,First Name,Company,Email Status',
  ...Array.from({length:n},(_,i)=>'ok@co'+i+'.example,Ava,Team '+i+',valid')].join('\r\n');
let browser;
const errors=[], requests=[];
try {
  browser=await chromium.launch({channel:process.env.BROWSER_CHANNEL || (process.platform==='win32'?'msedge':undefined),headless:true});
  const context=await browser.newContext({acceptDownloads:true});
  context.setDefaultTimeout(10000);
  // A protected preview authenticates the visitor before running the function.
  // Observe only the synthetic login cookie at the loopback server boundary.
  const previewSessions = [];
  await context.addCookies([{name:'preview_session',value:'fixture',url:root+'/',httpOnly:true,sameSite:'Strict'}]);
  server.prependListener('request',req=>{
    if(req.url==='/api/web-access' && req.method==='POST') {
      previewSessions.push(req.headers.cookie?.includes('preview_session=fixture') === true);
    }
  });
  context.on('page',page=>{
    page.on('pageerror',e=>errors.push(e.message));
    page.on('console',m=>{
      if ([key,'ok@control.example','opt@bad.example','ok@co0.example'].some(value=>m.text().includes(value))) {
        errors.push('Private fixture in browser console');
      } else if(m.type()==='error') errors.push(m.text());
    });
  });
  await context.exposeBinding('reportViolation',(_,directive)=>errors.push('CSP '+directive));
  await context.addInitScript(()=>document.addEventListener('securitypolicyviolation',e=>window.reportViolation(e.effectiveDirective)));
  await context.route('**/*',async r=>{
    const req=r.request();
    const url=new URL(req.url());
    if (url.protocol==='blob:' || url.protocol==='data:') return r.continue();
    const metadata = decodeURIComponent(url.href)+' '+JSON.stringify(req.headers());
    if ([key,'ok@control.example','opt@bad.example','lea@spring.example','Private Alpha copy','order@client.example'].some(v=>metadata.includes(v))) {
      errors.push('Private fixture in request metadata');
      return r.abort();
    }
    if (url.origin!==root) { errors.push('Unexpected request to '+url.origin);return r.abort(); }
    if (req.method()!=='GET') requests.push([url.pathname,req.postData()]);
    if(hud && url.pathname==='/.netlify/scripts/hud'){
      return r.fulfill({contentType:'text/javascript',body:readFileSync(hud)});
    }
    if(hud && req.resourceType()==='document'){
      const resp=await r.fetch();
      const tag='<script async src="/.netlify/scripts/hud?variant=public" data-nf-variant="public" data-app-host="app.netlify.com" data-account-tier="free"></script>';
      return r.fulfill({response:resp,body:(await resp.text()).replace('</body>',tag+'</body>')});
    }
    return r.continue();
  });
  // Delay the final dependency, just as on a cold long-distance navigation.
  const cold=await context.newPage();
  let resume;
  const paused=new Promise(resolve=>{resume=resolve;});
  await cold.route('**/auditor/pro.js',async route=>{ await paused; await route.continue(); });
  await cold.goto(root+'/auditor/',{waitUntil:'domcontentloaded'});
  await cold.waitForFunction(()=>document.title.startsWith('CSV Hygiene'));
  assert.equal(await cold.locator('#workspace').getAttribute('aria-busy'),'true');
  assert(await cold.locator('#workspace').evaluate(node=>node.inert));
  for (const name of ['sample','choose']) assert(await cold.locator('#'+name).isDisabled());
  resume();
  await cold.locator('#sample').click();
  await cold.waitForFunction(()=>document.querySelector('#segment-count').textContent.includes('12 Ready'));
  assert(await cold.locator('#choose').isEnabled());
  assert.equal(await cold.locator('#workspace').getAttribute('aria-busy'),null);
  await cold.close();
  console.log('Cold start blocks premature CSV actions and handles the first enabled click');
  const p=await context.newPage();
  const el=id=>p.locator(id);
  const click=id=>el(id).click();
  const text=id=>el(id).textContent();
  const waitText=(id,contains)=>p.waitForFunction(([selector,value])=>document.querySelector(selector)?.textContent.includes(value),[id,contains]);
  const upload=(id,body)=>el(id).setInputFiles({name:'fixture.csv',mimeType:'text/csv',buffer:Buffer.from(body)});
  const open=async tab=>{
    await p.evaluate(tab=>location.hash=tab,tab);
    await el('[data-panel="'+tab+'"]').waitFor({state:'visible'});
  };
  const load=async(csv,count)=>{
    await open('audit');
    await upload('#file',csv);
    await waitText('#status',count+' imported rows');
    await el('#results').waitFor({state:'visible'});
  };
  const file=async selector=>{
    const [download]=await Promise.all([p.waitForEvent('download'),click(selector)]);
    return readFileSync(await download.path(),'utf8');
  };
  for (const [width,height] of [[320,640],[360,740],[390,844],[768,1024],[1280,720],[1440,900]]) {
    await p.setViewportSize({width,height});
    for (const path of ['/privacy','/terms','/','/auditor/']) {
      await p.goto(root+path);
      if (hud) await el('iframe').first().waitFor({state:'visible'});
      if(path==='/privacy'||path==='/terms') {
        const heading=path==='/privacy'?'Privacy Policy':'Terms of Service';
        assert.equal(await text('h1'),heading);
        assert.equal(await el('header nav a[aria-current="page"]').getAttribute('href'),path);
        assert(await p.evaluate(()=>[...document.querySelectorAll('a[href^="#"]')].every(a=>document.getElementById(a.hash.slice(1)))));
        assert.equal(await el('.legal-index a').count(),await el('article section').count());
        if (process.env.CYBERLEAD_SCREEN_DIR && height!==720) {
          await p.screenshot({path:process.env.CYBERLEAD_SCREEN_DIR+path+'-'+width+'.png'});
        }
        await click('.legal-index a[href="#orders"]');
        assert.equal(new URL(p.url()).hash,'#orders');
        assert(await el('#orders h2').isVisible());
      } else if(path==='/') {
        for (const slug of ['/privacy','/terms']) assert.equal(await el('footer a[href="'+slug+'"]').count(),1);
        assert.equal(await el('meta[name=robots][content*=noindex]').count(),0);
        if (width <= 390) {
          await p.waitForFunction(()=>!document.querySelector('[data-turn]').disabled);
          assert(await p.evaluate(()=>document.querySelector('.controls').getBoundingClientRect().bottom <=
            document.querySelector('.stage').getBoundingClientRect().top + 1),'Controls must not cover Ember');
          const base = width===390 ? 0 : await el('.controls').evaluate(e=>{
            const rect=e.getBoundingClientRect();
            return Math.max(0,rect.bottom+scrollY-innerHeight+132);
          });
          for (const offset of [base,base+64,base+140]) {
            await p.evaluate(y=>window.scrollTo({top:y,behavior:'instant'}),offset);
            await p.waitForTimeout(200); // allow the collision-aware pause toggle to settle
            const covered = await p.evaluate(()=>[...document.querySelectorAll('.controls button,[data-motion]')].filter(el=>{
              const {left,top,width,height}=el.getBoundingClientRect();
              return [0.12,0.5,0.88].some(x=>!el.contains(document.elementFromPoint(left+width*x,top+height/2)));
            }).map(el=>el.textContent));
            assert.deepEqual(covered,[], 'Ember controls covered at '+width+' scroll '+offset+': '+covered.join(', '));
          }
          await click('[data-motion]');
          assert.equal(await el('[data-motion]').getAttribute('aria-pressed'),'false');
          await click('[data-motion]');
          assert.equal(await el('[data-motion]').getAttribute('aria-pressed'),'true');
          await click('[data-turn="-1"]');
          await click('[data-turn="1"]');
          if (process.env.CYBERLEAD_SCREEN_DIR) await p.screenshot({path:process.env.CYBERLEAD_SCREEN_DIR+'/ember-qa-'+width+'.png'});
        }
      }
      else {
        await p.waitForFunction(()=>document.title.startsWith('CSV Hygiene'));
        if (width<=390) {
          await click('#ember-companion');
          assert.equal(await el('#ember-companion').getAttribute('aria-pressed'),'true');
          await click('#ember-companion');
          assert.equal(await el('#ember-companion').getAttribute('aria-pressed'),'false');
        }
        await click('#sample');
        await waitText('#segment-count','12 Ready');
        assert.equal(await el('#local-json').isDisabled(),false);
        if(width===1440){
          const [policy]=await Promise.all([p.waitForEvent('popup'),click('a[href="/privacy#browser"]')]);
          await policy.locator('#browser').waitFor();
          assert.match(await policy.locator('#browser').textContent(),/Zero Data Retention/);
          await policy.locator('header a[href="/terms"]').click();
          await policy.locator('#plans').waitFor();
          assert.equal(await policy.locator('h1').textContent(),'Terms of Service');
          await policy.close();
          await waitText('#segment-count','12 Ready');
        }
      }
      assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'overflow '+width+' '+path);
    }
  }
  console.log('Four routes, six viewports, mobile Ember controls, legal navigation, sample, no overflow. HUD fixture enabled:',Boolean(hud));
  const order=await context.newPage();
  await order.goto(root+await el('#plan-actions a').getAttribute('href'));
  await order.locator('#order[open]').waitFor();
  assert.match(await order.locator('#order-title').textContent(),/Pro/);
  // Simulate denied clipboard access. No real clipboard or mail client is used.
  await order.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:{
    writeText:async()=>{throw new Error('Clipboard unavailable')}
  }}));
  const orderCopy=order.locator('#order-copy');
  await order.locator('#order-name').fill('Casey');
  await order.locator('#order-email').fill('order@client.example');
  await order.locator('#copy-order').click();
  assert.match(await orderCopy.inputValue(),/Card invoice/);
  await order.locator('input[name=payment]').last().check();
  assert(await orderCopy.isHidden());
  assert.equal(await orderCopy.inputValue(),'');
  assert.equal(await order.locator('#order-status').textContent(),'');
  await order.locator('#copy-order').click();
  assert.match(await orderCopy.inputValue(),/USDT/);
  await order.locator('#order-email').fill('other@client.example');
  assert(await orderCopy.isHidden());
  assert.equal(await orderCopy.inputValue(),'');
  await order.locator('#copy-order').click();
  assert.match(await orderCopy.inputValue(),/other@client\.example/);
  assert.doesNotMatch(await orderCopy.inputValue(),/order@client\.example|Card invoice/);
  await order.evaluate(()=>navigator.clipboard.writeText=async()=>{});
  await order.locator('#copy-order').click();
  assert(await orderCopy.isHidden());
  assert.equal(await orderCopy.inputValue(),'');
  assert.match(await order.locator('#order-status').textContent(),/copied/);
  await order.evaluate(()=>{
    navigator.clipboard.writeText=()=>new Promise((resolve,reject)=>{window.rejectCopy=reject});
  });
  await order.locator('#copy-order').click();
  await order.locator('#order-name').fill('Casey Updated');
  await order.evaluate(()=>window.rejectCopy(new Error('Delayed denial')));
  assert(await orderCopy.isHidden());
  assert.equal(await orderCopy.inputValue(),'');
  await order.evaluate(()=>navigator.clipboard.writeText=async value=>{ window.copiedOrder=value; });
  for (const [plan,price] of [['leads','$99'],['launch','$249'],['pilot','Free audit'],['pro','$19']]){
    await order.locator('#close-order').click();
    await order.locator('[data-order="'+plan+'"]').click();
    assert.equal(await order.locator('#order-email').inputValue(),'');
    assert.equal(await order.locator('#payment-choice').isHidden(),plan==='pilot');
    await order.locator('#order-name').fill('Casey');
    await order.locator('#order-email').fill('order@client.example');
    await order.locator('#copy-order').click();
    const draft=await order.evaluate(()=>window.copiedOrder);
    assert(draft.startsWith('To: info@cyberleadai.com') && draft.includes(price));
    assert.equal(draft.includes('Payment method: Card invoice'),plan!=='pilot');
  }
  await order.locator('#close-order').click();
  await order.locator('#demo-fix').click();
  assert.match(await order.locator('#demo-estimate').textContent(),/2 of 3 Ready/);
  await order.locator('#demo-reset').click();
  assert.match(await order.locator('#demo-estimate').textContent(),/1 of 3 Ready/);
  await order.close();
  console.log('Order fallback cleared after payment, email and clipboard changes');
  const lookedUp = [];
  const resolver='https://cloudflare-dns.com/dns-query*';
  await p.route(resolver,route=>{
    const params=new URL(route.request().url()).searchParams;
    lookedUp.push([params.get('name'),params.get('type')]);
    return route.fulfill({json:{Status:0,Answer:[{type:15,data:'10 aspmx.l.google.com.'}]}});
  });
  const verifyMX=async()=>{
    await open('diagnostics');
    assert.equal(await el('#verify-mx').isEnabled(),true);
    await click('#verify-mx');
    await waitText('#mx-status','domains checked');
  };
  // Inert markup stays literal in the preview and an unsupported URI gets no anchor.
  const markup='<b data-test="csv">Team</b>';
  await load(CSV.unparse([['Email','First Name','Company','Email Status','Opener','source_url'],
    ['person@team.example','Chris',markup,'valid','See '+markup,'data:text/plain,test']]),'1');
  assert((await text('#table-body')).includes(markup));
  assert.equal(await el('#table-body [data-test],#table-body a').count(),0);
  assert.equal(await text('#segment-count'),'0 Ready · 1 Manual Review · 0 Excluded');
  await load(batch(1).replace(',valid',',unknown'),'1');
  await verifyMX();
  await waitText('#segment-count','1 Manual Review');
  assert.equal(await text('#readiness-value'),'0%');
  await load(batch(1),'1');
  await open('signal');
  await el('#shield-copy').fill('Can we discuss your sales process this week?');
  await waitText('#readiness-value','75%');
  await verifyMX();
  await waitText('#readiness-value','100%');
  await open('signal');
  for (const field of ['#dry-template','#snippet-subject']) {
    await el(field).fill('...');
    assert.equal(await text('#readiness-value'),'85%',field+' has zero words');
    await el(field).fill('');
    assert.equal(await text('#readiness-value'),'100%');
  }
  await el('#snippet-subject').fill('...');
  await el('#dry-template').fill('Hi {{first_name}}');
  await click('#run-dry');
  await waitText('#dry-status','1 previews');
  assert.match(await text('#dry-status'),/1 with template or AI errors/);
  assert.equal(await text('#readiness-value'),'85%');
  await el('#snippet-subject').fill('');
  await el('#dry-template').fill('Buy now!');
  await waitText('#readiness-value','85%');
  await el('#dry-template').fill('');
  await waitText('#readiness-value','100%');
  for (const [template,score] of [['Hi {{missing_field}}','85%'],['Hi {{first_name}}','100%']]) {
    await el('#dry-template').fill(template);
    await waitText('#readiness-value','85%');
    await click('#run-dry');
    await waitText('#dry-status','1 previews');
    await waitText('#readiness-value',score);
  }
  await el('#dry-template').fill('');
  await open('diagnostics');
  await el('#dns-domain').fill('sender.example');
  await waitText('#readiness-value','0%');
  await click('#check-dns');
  await waitText('#dns-status','DNS results for sender.example');
  assert.equal(await text('#readiness-value'),'0%');
  await el('#dns-domain').fill('');
  assert.equal(await el('#dns-results dt').count(),0);
  await open('signal');
  await el('#shield-copy').fill('Free discount, buy now!');
  await waitText('#readiness-value','85%');
  await el('#shield-copy').fill('');
  await p.unroute(resolver);
  assert.deepEqual(lookedUp.sort(),[['co0.example','MX'],['co0.example','MX'],
    ['sender.example','MX'],['sender.example','TXT'],['_dmarc.sender.example','TXT']].sort());
  console.log('Manual Review live MX eligibility and changing Launch Readiness passed');
  // A real planner edit in either panel must revoke a previously valid pilot.
  await p.route(resolver,route=>{
    const params=new URL(route.request().url()).searchParams;
    const mx=params.get('type')==='MX', name=params.get('name');
    const data=mx?'10 mx.example.':name.startsWith('_dmarc.')?'v=DMARC1; p=reject':'v=spf1 mx -all';
    return route.fulfill({json:{Status:0,Answer:[{name,type:mx?15:16,data}]}});
  });
  await open('signal');
  await el('#shield-copy').fill('Can we discuss your sales process this week?');
  await open('launch');
  for (const [field,value] of [['warm-active','21'],['warm-target','10'],['daily-limit','10'],['warm-bounce','0']]) {
    await el('#'+field).fill(value);
  }
  await open('diagnostics');
  await el('#dns-domain').fill('pilot.example');
  await click('#check-dns');
  await waitText('#dns-status','DNS results for pilot.example');
  for (const provider of ['google','microsoft','yandex']) await el('#seed-'+provider).selectOption('inbox');
  const approval=async ok=>{
    assert.equal(await text('#launch-approval'),ok?'Approved for pilot':'Review required');
    assert.equal(await text('#readiness-value'),ok?'100%':'0%');
    assert.equal(await el('#proof-build').isDisabled(),!ok);
    assert.match(await text('#flight-text'),ok?/PRE-FLIGHT CHECKED/:/HOLD/);
  };
  await approval(true);
  await open('agency-tools');
  await click('#proof-build');
  const proof=await file('#proof-save');
  assert.match(proof,/CL-FP-[0-9A-Z]{4}/);
  assert.doesNotMatch(proof,/ok@co0\.example/);
  await open('launch');
  await el('#daily-limit').fill('200');
  await approval(false);
  await open('settings');
  await el('#pace-daily-limit').fill('10');
  await approval(true);
  await el('#pace-daily-limit').fill('');
  await approval(false);
  await el('#pace-daily-limit').fill('10');
  await approval(true);
  await open('diagnostics');
  await el('#dns-domain').fill('');
  await el('#shield-bounce').fill('');
  await p.unroute(resolver);
  console.log('Dry Run word checks, planner limits, pilot approval and Flight Pass holds passed');
  await load('\ufeffsep=;\r\n'+batch(500).replaceAll(',',';'),'500');
  await upload('#file','sep=;\r\n'+batch(501).replaceAll(',',';'));
  await waitText('#status','Starter allows 500');
  assert(await el('#results').isHidden());
  await load(batch(500),'500');
  const campaign='[data-export="instantly"]';
  for(const button of [campaign,'[data-export="clay"]','#launch-pack','#local-json','#claygent-toggle']){
    assert(await el(button).isDisabled(),button+' locked on Starter');
  }
  await upload('#file',batch(501));
  await waitText('#status','Starter allows 500');
  assert(await el('#results').isHidden());
  await load(fixture,'6');
  const expected='1 Ready · 1 Manual Review · 4 Excluded';
  assert.equal(await text('#segment-count'),expected);
  await open('export');
  p.once('dialog',d=>d.dismiss());
  await click('[data-export="review"]');
  await waitText('#integrity','Review download cancelled');
  p.once('dialog',d=>d.accept());
  const review=CSV.parse(await file('[data-export="review"]')).data;
  assert.deepEqual(review.slice(1).map(r=>r[0]),['first@review.example']);
  await open('audit');
  await click('#activate-open');
  await el('#access-key').fill('CL-PRO-short');
  await click('#activate-form button');
  await waitText('#access-status','24–128');
  assert.equal(await el(campaign).isDisabled(),true);
  await el('#access-key').fill(key);
  await click('#activate-form button');
  await waitText('#plan-tier','Pro');
  assert.equal(await el('#access-key').inputValue(),'');
  assert(!await p.evaluate(k=>[localStorage,sessionStorage].some(s=>JSON.stringify(s).includes(k)),key));
  console.log('Starter 500/501, review export, Pro request, activation and key privacy passed');
  // Imported personalization must not become the next campaign's copy.
  const sourceCopy='Email,First Name,Company,Email Status,Opener,source_url\n'+
    'ava@team.example,Ava,Team,valid,Hi Ava,https://team.example/info';
  const inspectCopy=async()=>{
    await load(sourceCopy,'1');
    await open('signal');
    await click('#inspect-opener');
    await click('#spin-build');
    assert.equal(await el('#shield-copy').inputValue(),'Hi Ava');
    assert.match(await el('#spin-output').inputValue(),/Ava/);
  };
  const noImportedCopy=async()=>{
    assert.equal(await el('#shield-copy').inputValue(),'');
    assert.equal(await text('#copy-highlight'),'');
    assert.doesNotMatch(await text('#snippet-body'),/Ava/);
    assert(await el('#spin-result').isHidden());
    assert.equal(await el('#spin-output').inputValue(),'');
  };
  await load(sourceCopy.replace('Hi Ava','"Hi Ava\r\nHow are you?"'),'1');
  await open('signal');
  await click('#inspect-opener');
  await open('export');
  await el('#platform').selectOption('universal');
  assert.equal(await el('#shield-copy').inputValue(),'Hi Ava\nHow are you?');
  await el('#platform').selectOption('instantly');
  await inspectCopy();
  await open('agency-tools');
  await file('#review-sample');
  await waitText('#sample-status','sampled');
  await load(batch(1).replace('Ava','Ben'),'1');
  await noImportedCopy();
  assert.equal(await text('#readiness-value'),'60%');
  assert.equal(await text('#sample-status'),'');
  await inspectCopy();
  await open('audit');
  await upload('#file','Email,Name\n"broken');
  await waitText('#status','Unclosed quoted field');
  await noImportedCopy();
  await inspectCopy();
  await el('#shield-copy').fill('My own campaign draft');
  await load(batch(1),'1');
  assert.equal(await el('#shield-copy').inputValue(),'My own campaign draft');
  assert.equal(await el('#spin-output').inputValue(),'');
  await open('signal');
  await el('#shield-copy').fill('');
  console.log('CSV replacement and failed imports clear generated copy, preserving manual drafts');
  const routed='Email,First Name,Company,Email Status,MX Host\n'+
    'leo@sun.example,Leo,Sun,valid,aspmx.l.google.com\nanna@co.example,Anna,Northwind,valid,tenant.mail.protection.outlook.com';
  await load(routed,'2');
  await open('export');
  await el('#platform').selectOption('smartlead');
  await el('#provider-filter').selectOption({label:'Google Workspace'});
  assert.equal(await text(campaign),'Export for Smartlead · Google Workspace');
  assert.deepEqual(CSV.parse(await file(campaign)).data.slice(1).map(row=>row[0]),['leo@sun.example']);
  await load(routed.replace('leo@','mark@'),'2');
  await open('export');
  assert.equal(await el('#provider-filter').inputValue(),'');
  assert.equal(await text(campaign),'Export for Smartlead (Campaign Ready CSV)');
  assert.equal(await text('#export-count'),'2 Ready for Smartlead');
  assert.deepEqual(CSV.parse(await file(campaign)).data.slice(1).map(row=>row[0]),['mark@sun.example','anna@co.example']);
  console.log('Provider label, count and downloaded rows match after replacing a CSV');
  await load(CSV.unparse(table),'14');
  const consentCounts='1 Ready · 4 Manual Review · 9 Excluded';
  assert.equal(await text('#segment-count'),consentCounts);
  if(!await el('#map-id').isVisible()) await click('#mapping-fold summary');
  for (const key of ['id','linkedin','catchAll','domainStatus','verifiedAt','verification']) {
    await el('#map-'+key).selectOption('-1');
    assert.equal(await text('#segment-count'),consentCounts,'Ignored '+key);
  }
  await open('export');
  for (const platform of ['instantly','smartlead','lemlist','reply','woodpecker','universal']) {
    await el('#platform').selectOption(platform);
    const csv=CSV.parse(await file(campaign));
    assert.deepEqual(csv.errors,[]);
    assert.deepEqual(csv.data.slice(1).map(r=>r[0]),[control[0]],platform);
    const {leads}=JSON.parse(await file('#local-json'));
    assert.deepEqual(leads.map(lead=>lead.email??lead.Email),[control[0]],platform);
  }
  // A fresh mapping restores person URLs for the two LinkedIn integrations.
  await load(CSV.unparse(table),'14');
  await open('audit');
  if(!await el('#map-linkedin').isVisible()) await click('#mapping-fold summary');
  await el('#map-linkedin').selectOption(String(table[0].indexOf('LinkedIn URL')));
  await open('export');
  for(const [platform,column] of [['heyreach','profileUrl'],['expandi','profile_link']]){
    await el('#platform').selectOption(platform);
    const csv=CSV.parse(await file(campaign)).data;
    assert.equal(csv[0][0],column);
    assert.deepEqual(csv.slice(1).map(row=>row[0]),['https://www.linkedin.com/in/lea-0']);
    const {leads}=JSON.parse(await file('#local-json'));
    assert.deepEqual(leads.map(row=>row[column]),['https://www.linkedin.com/in/lea-0']);
    assert(!JSON.stringify(leads).includes('@'));
  }
  await el('#platform').selectOption('instantly');
  await el('#company-only').check();
  const enrichment=CSV.parse(await file('[data-export="clay"]')).data;
  const companies=enrichment.slice(1).filter(row=>row.at(-1)==='Company');
  assert.equal(companies.length,4);
  for(const row of companies){
    assert(row[3] && row[4]);
    assert(row.slice(0,-1).every((value,i)=>i===3 || i===4 || value===''));
  }
  await el('#company-only').uncheck();
  const clay=CSV.parse(await file('[data-export="clay"]')).data;
  assert.deepEqual(clay.slice(1).map(row=>row[0]),[control[0]]);
  const pack=await file('#launch-pack');
  assert(pack.startsWith('PK') && pack.includes('audit-report.txt') && pack.includes(control[0]));
  assert.doesNotMatch(pack,/lea[1-9]\d*@/);
  p.once('dialog',d=>d.accept());
  const held=CSV.parse(await file('[data-export="quarantine"]')).data;
  assert.deepEqual(held.slice(1).map(row=>row[0]),['lea4@co4.example','lea5@co5.example','lea6@co6.example','lea7@co7.example']);
  assert.match(held[4].at(-1),/Invalid verification date/);
  assert.match(await text('#integrity'),/^Quarantine CSV integrity check passed/);
  console.log('Consent and remapping passed for eight CSV/JSON platforms, Clay, Launch Pack, approval HTML and Quarantine');
  await load(fixture,'6');
  await open('export');
  for(const platform of ['instantly','smartlead','lemlist','reply','woodpecker','universal']){
    await el('#platform').selectOption(platform);
    const csv=CSV.parse(await file(campaign));
    assert.deepEqual(csv.errors,[]);
    assert.deepEqual(csv.data.slice(1).map(r=>r[0]),['ok@control.example'],platform);
    const {leads}=JSON.parse(await file('#local-json'));
    assert.deepEqual(leads.map(lead=>lead.email??lead.Email),['ok@control.example'],platform);
  }
  assert(!await el('#claygent-toggle').isDisabled());
  await open('agency-tools');
  if(!await el('#save-snapshot').isVisible()) await p.getByText('Verify after Clay / Import',{exact:true}).click();
  await click('#save-snapshot');
  await waitText('#snapshot-status','1 approved');
  await upload('#compare-file',fixture.replace('Control,valid','Control,unsubscribed'));
  await waitText('#diff-results','Verification status changed');
  assert.match(await text('#diff-results'),/unsubscribed/);
  console.log('Six CSV and six JSON campaign downloads, consent loss in baseline passed');
  await open('settings');
  const client='#suppression-text',agency='#agency-blocklist';
  for(const domain of ['target.example','next.example']){
    await upload('#suppression-file','Domain\n'+domain);
    await p.waitForFunction(value=>document.querySelector('#suppression-text').value.includes(value),domain);
  }
  assert.equal(await el(client).inputValue(),'target.example\nnext.example');
  await open('audit');
  if(!await el('#map-website').isVisible()) await click('#mapping-fold summary');
  await el('#map-website').selectOption('-1');
  assert.match(await text('#segment-count'),/^0 Ready/);
  await open('settings');
  for(const accept of [false,true]){
    const dialog=p.waitForEvent('dialog');
    await upload('#replace-file','Domain\nreplaced.example');
    const confirm=await dialog;
    if(accept) await confirm.accept(); else await confirm.dismiss();
    await p.waitForFunction(()=>document.querySelector('#clear-suppression').hidden);
    assert.equal(await el(client).inputValue(),accept?'replaced.example':'target.example\nnext.example');
  }
  assert.equal(await text('#segment-count'),expected);
  await upload('#suppression-file','Domain\nbad@@address');
  await waitText('#suppression-status','No changes applied');
  assert(await el(campaign).isDisabled());
  await click('#clear-suppression');
  assert.equal(await el(client).inputValue(),'replaced.example');
  for(const value of ['one.example','two.example']){
    await el(agency).fill(value);
    await click('#agency-block-save');
  }
  assert.equal(await el(agency).inputValue(),'one.example\ntwo.example');
  const tab=await context.newPage();
  await tab.goto(root+'/auditor/#settings');
  await tab.locator('#agency-blocklist').waitFor({state:'visible'});
  const invalid='right.example\nbroken@@example';
  await el(agency).fill(invalid);
  await click('#agency-block-save');
  await waitText('#agency-block-status','line');
  await el(client).fill(invalid);
  assert(await el(campaign).isDisabled());
  await tab.waitForFunction(value=>['agency-blocklist','suppression-text'].every(id=>document.getElementById(id).value===value),invalid);
  await p.reload();
  await open('settings');
  await p.waitForFunction(value=>document.querySelector('#suppression-text').value===value,invalid);
  assert.equal(await el(agency).inputValue(),invalid);
  assert.match(await text('#plan-tier'),/Starter/);
  await click('#agency-block-cancel');
  assert.equal(await el(agency).inputValue(),'one.example\ntwo.example');
  await el(agency).fill('three.example');
  p.once('dialog',d=>d.accept());
  await click('#agency-block-replace');
  assert.equal(await el(agency).inputValue(),'three.example');
  await el(client).fill('replaced.example');
  await el(client).fill('added.example');
  await click('#merge-edit');
  assert.equal(await el(client).inputValue(),'replaced.example\nadded.example');
  await el(client).fill('last.example');
  p.once('dialog',d=>d.dismiss());
  await click('#replace-edit');
  await click('#discard-edit');
  assert.equal(await el(client).inputValue(),'replaced.example\nadded.example');
  await el(client).fill('last.example');
  p.once('dialog',d=>d.accept());
  await click('#replace-edit');
  assert.equal(await el(client).inputValue(),'last.example');
  await upload('#agency-block-file','Domain\nfile.example');
  await p.waitForFunction(()=>document.querySelector('#agency-blocklist').value==='file.example');
  await click('#agency-block-save');
  assert.equal(await el(agency).inputValue(),'three.example\nfile.example');
  await tab.close();
  console.log('Blocklists, confirmation, remapping, failed import, drafts across tabs and reload passed');
  await open('audit');
  await click('#activate-open');
  await el('#access-key').fill(key);
  await click('#activate-form button');
  await waitText('#plan-tier','Pro');
  await load(batch(50000),'50,000');
  assert.match(await text('#segment-count'),/^50,000 Ready/);
  await upload('#file',batch(50001));
  await waitText('#status','at most 50,000');
  assert(await el('#results').isHidden());
  const agencyPage=await context.newPage();
  await agencyFlow(agencyPage,root,assert);
  await agencyPage.close();
  assert.deepEqual(requests.map(([url,body])=>[url,JSON.parse(body).key===key,Object.keys(JSON.parse(body))]),
    Array(2).fill(['/api/web-access',true,['key']]));
  assert.deepEqual(previewSessions,[true,true],'Both activations must preserve the same-origin preview login');
  assert.deepEqual(errors,[]);
  console.log('Pro 50,000/50,001, only two key checks, no console errors or CSP violations');
} finally {
  if(errors.length) console.error(errors.slice(0,4));
  await browser?.close();
  server.close();
}
