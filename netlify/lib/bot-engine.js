import { randomInt } from 'node:crypto';
import { CSV, detect, run, suppression } from '../../core/auditorEngine.js';
import { buildExport, checkedCSV, platforms } from '../../core/platformAdapter.js';
import { rules } from '../../core/complianceShield.js';
import { analyzeCopy, safeRewrite } from '../../core/spamShield.js';
import { flight, passLines } from '../../core/proof.js';
import { auditDomain, normalizeDomain, recipientMX } from './dns-audit.js';

export class InputError extends Error {}
export const fileLimit = 8 * 1024 * 1024;
export function checkFile({name, size}) {
  if (!/\.csv$/i.test(name||'')) throw new InputError('Send a UTF-8 .csv file.');
  if (Number(size)>fileLimit) throw new InputError('The file exceeds the 8 MiB bot transfer limit.');
}

export async function downloadCSV(url,headers={}) {
  const response = await fetch(url,{headers,redirect:'error',signal:AbortSignal.timeout(10000)});
  if (!response.ok || !response.body) throw new Error('File download failed');
  checkFile({name:'input.csv',size:response.headers.get('content-length')});
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size>fileLimit) throw new InputError('The file exceeds the 8 MiB bot transfer limit.');
    chunks.push(chunk);
  }
  try {
    return new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks));
  } catch { throw new InputError('Save the CSV as UTF-8 and send it again.'); }
}

export async function auditCSV(text, tier, caption='') {
  if (text.includes('\0') || /^\s*<(?:!doctype|html)\b/i.test(text)) throw new InputError('Expected a UTF-8 CSV file.');
  const {data,errors} = CSV.parse(text,{skipEmptyLines:'greedy',preview:tier==='Free'?102:Infinity});
  if (errors.length || data.length<2) throw new InputError('Check CSV quotes, headers and data rows.');
  const headers = data.shift();
  if (tier==='Free' && data.length>100) throw new InputError('Free allows 100 rows per audit. Use /auth with a Pro or Agency key.');
  if (data.some(row=>row.length!==headers.length)) throw new InputError('CSV columns do not match the header.');
  const mapping = detect(headers);
  if (mapping.email<0) throw new InputError('No email column detected. Use Email, First Name and Company Name headers.');
  const options = {normalize:true,cleanFirst:true,cleanCompany:true,cap:1,now:Date.now()};
  const stop = suppression([]);
  let rows = run(data,mapping,options,stop);
  const domains = new Set();
  for (const row of rows) {
    if (row.status==='Ready' && !row.mx && row.emailDomain) domains.add(row.emailDomain);
    if (domains.size===500) break;
  }
  const mx = await recipientMX(domains);
  if (mx.size) rows = run(data,mapping,{...options,mx},stop);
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
  if (!ready.length) lines.push('No campaign export. Check name, company, email and opener evidence.');
  const files = ready.length ? selected.map(platform=>{
    const {csv} = checkedCSV(CSV,buildExport(ready,'instantly',false,platform));
    return {name:card.id+'-'+platform+'.csv',bytes:Buffer.from(csv,'utf8')};
  }) : [];
  return {summary:lines.join('\n'),files};
}

export function command(text) {
  const match = text.match(/^\/?(auth|check|spam|opener|dns|help|csv)(?:@Cyberlead_audit_bot)?(?:\s+([\s\S]*))?$/i);
  if (match) return {name:match[1].toLowerCase(),arg:match[2]?.trim()||''};
  return {name:normalizeDomain(text)?'dns':'',arg:text};
}

async function dnsReport(arg) {
  const [host,selector,...extra] = arg.split(/\s+/);
  const domain = normalizeDomain(host);
  if (!domain || extra.length || (selector && !/^[a-z0-9][a-z0-9_-]{0,62}$/i.test(selector))) {
    throw new InputError('Use /dns example.com or /dns example.com selector1');
  }
  const {mx,spf,dkim,dmarc,verdict} = await auditDomain(domain,{selector});
  const icon = status=>status==='ok' ? '✅' : status==='missing' ? '❌' : '⚠️';
  const policy = ['reject','quarantine','none'].includes(dmarc.policy) ? 'p='+dmarc.policy : dmarc.status;
  const published = dkim.filter(k=>k.status==='published');
  const missing = dkim.filter(k=>k.status!=='published');
  const keys = published.length ? 'Published at '+published.map(k=>k.selector).join(', ') :
    'Unconfirmed. '+missing.map(k=>k.selector+' ('+k.status+')').join(', ');
  const spfText = spf.multiple ? 'Multiple records' : ['ok','warning'].includes(spf.status) ?
    'v=spf1 '+(spf.qualifier===undefined?'(no all)':spf.qualifier+'all') : spf.status;
  return [
    'DNS · '+domain,
    icon(mx.status)+' MX · '+(mx.nullMx?'Null MX':mx.providers?.map(p=>p==='custom'?'Other / gateway':p).join(', ')||mx.status),
    icon(spf.status)+' SPF · '+spfText,
    (published.length?'✅':'⚠️')+' DKIM · '+keys,
    icon(dmarc.status)+' DMARC · '+(dmarc.multiple?'Multiple records':policy)+(dmarc.strict?' (strict)':' (strict enforcement unconfirmed)'),
    verdict==='ok'?'DNS baseline passed. Verify signing and alignment in a test message.':'Review DNS before launch. For custom DKIM, run /dns domain selector.',
  ].join('\n');
}

export async function execute({name,arg},user,tier) {
  if (name==='dns') return dnsReport(arg);
  if (name==='auth') {
    if (!arg || arg.length>150) throw new InputError('Use /auth with your license key in private.');
    return user.activate(arg);
  }
  if (['check','spam','opener'].includes(name)) {
    if (!arg || arg.length>8000) throw new InputError('Use /check followed by your email or opener (up to 8,000 characters).');
    const report = analyzeCopy(arg);
    if (!report.words) throw new InputError('Include some text to check.');
    if (tier==='Free' && !await user.allowText()) throw new InputError('Free limit reached (3 text checks/day). Resets at 00:00 UTC. Use /auth to upgrade.');
    const flags = [...new Set([...report.signals,...report.matches.map(m=>m.label)])];
    const rewrite = safeRewrite(arg);
    return [
      'Spam risk '+report.score+'/10 · Naturalness '+report.naturalness+'%',
      'Plain text <90 words · '+(report.isPlain && report.words<=rules.maxWords?'PASS':'REVIEW')+' · '+report.words+' words',
      'Flags · '+(flags.join(', ')||'None'),
      'Suggested plain text',rewrite.length>1600?'Would it be useful to compare notes on your current priorities?':rewrite,
    ].join('\n');
  }
  throw new InputError('Use /help for commands.');
}
