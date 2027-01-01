import { parentPort, workerData } from 'node:worker_threads';
import { randomInt } from 'node:crypto';
import { CSV, detect, run, campaignSuppression, parseBlocklist } from '../../core/auditorEngine.js';
import { buildExport, checkedCSV, platforms } from '../../core/platformAdapter.js';
import { rules } from '../../core/complianceShield.js';
import { flight, passLines } from '../../core/proof.js';

class InputError extends Error {}
async function processFile({text, tier, caption, rowLimit}) {
  if (text.includes('\0') || /^\s*<(?:!doctype|html)\b/i.test(text)) throw new InputError('Expected a UTF-8 CSV file.');
  const {data,errors} = CSV.parse(text,{skipEmptyLines:'greedy',preview:tier==='Free'?102:rowLimit+2});
  if (errors.length || data.length<2) throw new InputError('Check CSV quotes, headers and data rows.');
  const headers = data.shift();
  if (tier==='Free' && data.length>100) throw new InputError('Free allows 100 rows per audit. Use /auth with a Pro or Agency key.');
  if (data.length>rowLimit) throw new InputError('Maximum 100,000 data rows per CSV. Split the file and retry.');
  if (data.some(row=>row.length!==headers.length)) throw new InputError('CSV columns do not match the header.');
  const mapping = detect(headers);
  if (mapping.email<0) throw new InputError('No email column detected. Use Email, First Name and Company Name headers.');
  const options = {normalize:true,cleanFirst:true,cleanCompany:true,cap:1,now:Date.now(),strictVerification:rules.strictVerification};
  const configured = process.env.CYBERLEAD_BOT_SUPPRESSION?.trim();
  const blocklist = parseBlocklist((configured || '').replace(/[\s,;]+/g, '\n'));
  // A partial blocklist is not a safe basis for downloads or DNS requests.
  if (blocklist.invalid.length) return {
    summary:'Server blocklist is invalid. No audit or export. Notify the bot administrator.',
    files:[], invalidBlocklist:blocklist.invalid,
  };
  const stop = campaignSuppression(blocklist.entries);
  let rows = run(data,mapping,options,stop);
  const domains = new Set();
  for (const row of rows) {
    if (row.status==='Ready' && row.emailDomain) domains.add(row.emailDomain);
    if (domains.size===500) break;
  }
  if (domains.size) {
    rows = null; // Allow the first pass to be collected before allocating the next.
    const mx = await new Promise(resolve => {
      parentPort.once('message',resolve);
      parentPort.postMessage({domains});
    });
    rows = run(data,mapping,{...options,mx,mxApplied:true},stop);
  }
  const ready = rows.filter(row=>row.status==='Ready');
  const selected = /\bsmartlead\b/i.test(caption) ? ['smartlead'] :
    /\binstantly\b/i.test(caption) ? ['instantly'] : ['instantly','smartlead'];
  const card = flight({
    id:'CL-FP-'+randomInt(36**4).toString(36).padStart(4,'0').toUpperCase(),
    date:new Date().toISOString().slice(0,16).replace('T',' '),
    selected:ready, total:rows.length, platform:selected.map(id=>platforms[id]).join(' / '),
  });
  const review = rows.filter(row=>row.status==='Manual Review').length;
  const lines = passLines(card,{bot:true});
  lines.push('Ready '+ready.length+' | Review '+review+' | Excluded '+(rows.length-review-ready.length));
  const pending = rows.filter(row=>row.code==='mx-pending').length;
  if (pending) lines.push('MX pending: '+pending+' held for review. Retry in a smaller batch.');
  if (!ready.length) lines.push('No campaign export. Check Email Status, MX, names and opener evidence.');
  const files = ready.length ? selected.map(platform=>{
    const {csv} = checkedCSV(CSV,buildExport(rows,'instantly',false,platform,'',stop));
    return {name:card.id+'-'+platform+'.csv',bytes:Buffer.from(csv,'utf8')};
  }) : [];
  return {summary:lines.join('\n'),files,invalidBlocklist:blocklist.invalid};
}
// .js follows the package type both in local ESM and Netlify's CommonJS archive.
processFile(workerData).then(
  result => parentPort.postMessage({result}),
  error => {
    if (!(error instanceof InputError)) throw error;
    parentPort.postMessage({error:error.message});
  },
);
