import { readFile } from 'node:fs/promises';

// A dedicated tab on the loopback preview, with synthetic clients and no live DNS.
export async function agencyFlow(p, root, assert) {
  const field = id => p.locator('#'+id);
  const tab = async name => {
    await p.evaluate(name => location.hash = name, name);
    await p.locator('[data-panel="'+name+'"]').waitFor();
  };
  const upload = (id,name,type,body) => field(id).setInputFiles({name,mimeType:type,buffer:Buffer.from(body)});
  const download = async id => {
    const [file] = await Promise.all([p.waitForEvent('download'),field(id).click()]);
    return readFile(await file.path());
  };
  const client = async name => {
    await tab('agency-tools');
    await upload('import-profile','profile.json','application/json',JSON.stringify({name,version:2}));
    await p.waitForFunction(name=>document.getElementById('active-client').textContent===name,name);
  };
  const load = async () => {
    await tab('audit');
    await upload('file','contacts.csv','text/csv',
      'Email,First Name,Company,Email Status\n'+
      'lea@spring.example,Lea,Spring,valid\n'+
      'peter@green.example,Peter,Green,valid\n'+
      'silva@night.example,Silva,Night,invalid');
    await field('results').waitFor();
  };
  await p.goto(root+'/auditor/#agency-tools');
  await client('QA Alpha');
  await tab('settings');
  await field('suppression-text').fill('spring.example');
  await load();
  assert.equal(await field('segment-count').textContent(),'1 Ready · 0 Manual Review · 2 Excluded');
  if (!await field('roi-cost').isVisible()) await p.locator('#summary-fold summary').click();
  await field('roi-cost').fill('875');
  await field('roi-credit').fill('4.25');
  await tab('launch');
  for (const id of ['warm-active','warm-last','warm-target']) await field(id).fill('30');
  await field('sim-catch').fill('70');
  await field('warm-pause').fill('1');
  await field('warm-bounce').fill('0.2');
  await tab('signal');
  await field('shield-copy').fill('Private Alpha copy');
  await tab('agency-tools');
  await field('save-profile').click();
  if (!await field('save-snapshot').isVisible()) await p.getByText('Verify after Clay / Import',{exact:true}).click();
  await field('save-snapshot').click();
  assert.match(await field('snapshot-status').textContent(),/1 approved/);
  const profile=(await download('export-profile')).toString();
  assert.equal(JSON.parse(profile).name,'QA Alpha');
  assert.doesNotMatch(profile,/\.example|Private Alpha/);
  const review=(await download('review-sample')).toString();
  assert.doesNotMatch(review,/@/);
  await field('agency-brand').fill('Alpha & Partners');
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIW2P4//8/AwAI/AL+XyWGXQAAAABJRU5ErkJggg==','base64');
  await upload('agency-logo','brand.png','image/png',png);
  await p.waitForFunction(()=>document.getElementById('report-status').textContent.includes('Logo ready'));
  const alpha=(await download('report-download')).toString();
  assert.match(alpha,/Alpha &amp; Partners/);
  assert.match(alpha,/data:image\/png/);
  assert.doesNotMatch(alpha,/\.example|Private Alpha/);
  await tab('export');
  const html=(await download('pass-html')).toString();
  assert.match(html,/CL-FP-[A-Z0-9]{4}/);
  assert.doesNotMatch(html,/lea@|peter@|silva@/);
  const pass=await download('pass-png');
  assert.equal(pass.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
  await client('QA Beta');
  assert.equal(await field('row-total').textContent(),'No CSV loaded');
  assert.equal(await field('flight-text').textContent(),'');
  assert.equal(await field('sample-status').textContent(),'');
  assert.equal(await field('report-status').textContent(),'');
  assert.match(await field('snapshot-status').textContent(),/No baseline/);
  for (const id of ['warm-active','warm-last','warm-target','warm-pause','sim-catch','roi-cost','roi-credit']) {
    assert.equal(await field(id).inputValue(),await field(id).evaluate(el=>el.defaultValue),id);
  }
  for (const id of ['agency-logo','agency-brand','suppression-text','shield-copy','warm-bounce','shield-bounce']) {
    assert.equal(await field(id).inputValue(),'',id);
  }
  await load();
  assert.equal(await field('segment-count').textContent(),'2 Ready · 0 Manual Review · 1 Excluded');
  await tab('agency-tools');
  const beta=(await download('report-download')).toString();
  assert.doesNotMatch(beta,/Alpha|data:image\/png|\.example/);
  assert.match(beta,/\$0\.03 estimated credit value/);
  await field('profiles').selectOption({label:'QA Alpha'});
  assert.equal(await field('row-total').textContent(),'No CSV loaded');
  assert.equal(await field('suppression-text').inputValue(),'spring.example');
  assert.match(await field('snapshot-status').textContent(),/1 approved/);
  console.log('Agency profiles, local suppression, baseline, review sample, report isolation and Flight Pass HTML/PNG passed');
}
