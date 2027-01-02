import { createHmac, timingSafeEqual } from 'node:crypto';
import { connectLambda, getStore } from '@netlify/blobs';

export const footer = 'Verified by CyberLead AI · cyberlead.netlify.app';
export const watermark = (text, tier) => tier==='Free' ? text+'\n\n'+footer : text;

// Conditional writes keep a single bounded bucket per account across cold starts.
// Retry IDs prevent provider retries from consuming another daily allowance.
async function reserve(store, path, window, limit, request) {
  for (let i=0;i<6;i++) {
    const old = await store.getWithMetadata(path,{type:'json'});
    const ids = old?.data.window===window ? old.data.ids : [];
    if (ids.includes(request)) return true;
    if (ids.length>=limit) return false;
    const condition = old ? {onlyIfMatch:old.etag} : {onlyIfNew:true};
    const result = await store.setJSON(path,{window,ids:[...ids,request]},condition);
    if (result.modified) return true;
  }
  throw new Error('Quota storage busy');
}

export function account(event, network, identity, requestId) {
  const secret = network==='tg' ? process.env.TELEGRAM_BOT_TOKEN : process.env.SLACK_SIGNING_SECRET;
  const hash = value => createHmac('sha256',secret.trim()).update(value).digest('hex');
  const user = hash(network+':'+identity);
  const request = hash(user+':'+requestId);
  const keys = [];
  for (const tier of ['Pro','Agency']) {
    const type = tier.toUpperCase();
    const entries = (process.env['CYBERLEAD_'+type+'_KEYS'] || '').split(/[,\s]+/);
    const pattern = new RegExp('^CL-'+type+'-[a-zA-Z0-9_-]{24,128}$');
    for (const entry of entries) if (pattern.test(entry)) keys.push({tier, digest:hash('license:'+entry)});
  }
  let state;
  function store() {
    if (!state) {
      if (event.blobs) connectLambda(event);
      state = getStore({name:'cyberlead-bot-accounts',consistency:'strong'});
    }
    return state;
  }
  const path = 'license/'+user;
  return {
    async tier() {
      if (!keys.length) return 'Free';
      const active = await store().get(path);
      return keys.find(k=>k.digest===active)?.tier ?? 'Free';
    },
    async activate(key) {
      if (!keys.length) return 'No licenses configured.';
      if (!await reserve(store(),'attempts/'+user,Math.floor(Date.now()/900000),8,request)) {
        return 'Too many attempts. Try again in 15 minutes.';
      }
      const digest = Buffer.from(hash('license:'+key),'hex');
      const match = keys.find(k=>timingSafeEqual(digest,Buffer.from(k.digest,'hex')));
      if (!match) return 'Invalid license key.';
      await store().set(path,match.digest);
      return match.tier+' activated. Unlimited text checks, no watermark. CSV limits: 100,000 rows, 15 MiB and 10 seconds per file.';
    },
    allowText() {
      return reserve(store(),'checks/'+user,new Date().toISOString().slice(0,10),3,request);
    },
    async claimFile(fileId) {
      // Redelivered webhooks must not send multiple copies.
      const result = await store().set('delivery/'+hash(user+':'+fileId),'1',{onlyIfNew:true});
      return result.modified;
    },
  };
}
