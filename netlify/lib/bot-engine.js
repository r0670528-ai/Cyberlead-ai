import { Worker } from 'node:worker_threads';
import { resolve as resolvePath } from 'node:path';
import { rules } from '../../core/complianceShield.js';
import { analyzeCopy, safeRewrite } from '../../core/spamShield.js';
import { auditDomain, normalizeDomain, recipientMX } from './dns-audit.js';

export class InputError extends Error {}
export const fileLimit = 15 * 1024 * 1024;
export const rowLimit = 100000;
const timeoutMessage = 'CSV processing exceeded 10 seconds. Split the file into smaller batches and retry.';
const sizeMessage = 'Maximum CSV size is 15 MiB. Split the file and retry.';
export function checkFile({name, size}) {
  if (!/\.csv$/i.test(name||'')) throw new InputError('Send a UTF-8 .csv file.');
  if (Number(size)>fileLimit) throw new InputError(sizeMessage);
}

export async function downloadCSV(url,headers={},signal=AbortSignal.timeout(10000)) {
  try {
    const response = await fetch(url,{headers,redirect:'error',signal});
    if (!response.ok || !response.body) throw new Error('File download failed');
    if (Number(response.headers.get('content-length')) > fileLimit) {
      await response.body.cancel();
      throw new InputError(sizeMessage);
    }
    const decoder = new TextDecoder('utf-8',{fatal:true});
    let text = '', size = 0;
    for await (const chunk of response.body) {
      size += chunk.byteLength;
      if (size>fileLimit) throw new InputError(sizeMessage);
      try { text += decoder.decode(chunk,{stream:true}); }
      catch { throw new InputError('Save the CSV as UTF-8 and send it again.'); }
    }
    try { return text + decoder.decode(); }
    catch { throw new InputError('Save the CSV as UTF-8 and send it again.'); }
  } catch (error) {
    if (signal.aborted || error.name==='TimeoutError') throw new InputError(timeoutMessage);
    throw error;
  }
}

// One budget for the streamed download, parsing, both passes, DNS and export.
// A timer alone cannot interrupt synchronous CSV work on the function thread.
export async function auditUpload(url, headers, tier, caption) {
  const deadline = performance.now()+10000;
  const text = await downloadCSV(url,headers,AbortSignal.timeout(10000));
  return auditCSV(text,tier,caption,deadline);
}

export async function auditCSV(text, tier, caption='', deadline=performance.now()+10000) {
  checkFile({name:'input.csv',size:Buffer.byteLength(text,'utf8')});
  deadline = Math.min(deadline, performance.now()+10000);
  const remaining = deadline-performance.now();
  if (!(remaining>0)) throw new InputError(timeoutMessage);
  const controller = new AbortController();
  const timer = setTimeout(()=>controller.abort(),remaining);
  let worker;
  try {
    return await new Promise((resolve,reject)=>{
      const timeout = () => reject(new InputError(timeoutMessage));
      controller.signal.addEventListener('abort',timeout,{once:true});
      worker = new Worker(resolvePath('netlify/lib/csv-worker.js'), {
        workerData:{text,tier,caption:caption||'',rowLimit},
        resourceLimits:{maxOldGenerationSizeMb:384,maxYoungGenerationSizeMb:32},
      });
      worker.on('message',message=>{
        if (controller.signal.aborted || performance.now()>=deadline) return timeout();
        if (message.domains) {
          recipientMX(message.domains,controller.signal).then(mx=>{
            if (!controller.signal.aborted) worker.postMessage(mx);
          }).catch(reject);
        } else if (message.error) reject(new InputError(message.error));
        else {
          const {invalidBlocklist,...result} = message.result;
          if (invalidBlocklist.length) console.error('CYBERLEAD_BOT_SUPPRESSION: invalid entries at positions '+invalidBlocklist.slice(0,20).join(', '));
          for (const file of result.files) file.bytes = Buffer.from(file.bytes);
          resolve(result);
        }
      });
      worker.once('error',error=>reject(error.code==='ERR_WORKER_OUT_OF_MEMORY'
        ? new InputError('CSV exceeds available memory. Split the file and retry.') : error));
      worker.once('exit',()=>reject(new Error('CSV worker exited without a result')));
    });
  } finally {
    clearTimeout(timer);
    if (!controller.signal.aborted) controller.abort();
    await worker?.terminate();
  }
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
    'v=spf1 '+(spf.qualifier===undefined?'(no all)':spf.qualifier+'all')+(spf.issue?' · '+spf.issue:'') : spf.status;
  return [
    'DNS · '+domain,
    icon(mx.status)+' MX · '+(mx.nullMx?'Null MX':mx.providers?.map(p=>p==='custom'?'Other / gateway':p).join(', ')||mx.status),
    icon(spf.status)+' SPF · '+spfText,
    (published.length?'✅':'⚠️')+' DKIM · '+keys,
    icon(dmarc.status)+' DMARC · '+(dmarc.multiple?'Multiple records':policy)+(dmarc.strict && !dmarc.issue?' (strict)':' (strict enforcement unconfirmed)')+(dmarc.issue?' · '+dmarc.issue:''),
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
