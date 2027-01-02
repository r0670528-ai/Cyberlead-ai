import { createHmac, timingSafeEqual } from 'node:crypto';
import { account, watermark } from '../lib/bot-access.js';
import { command, execute, InputError } from '../lib/bot-engine.js';

const AUDITOR_URL = 'https://cyberlead.netlify.app';
const HELP = [
  '👋 *CyberLead AI DNS & Deliverability Auditor*',
  '/cyberlead dns example.com [DKIM selector]',
  '/cyberlead check <email or opener>',
  '/cyberlead auth <license key>',
  'DM a CSV file to the app. Add Instantly or Smartlead in the file message to choose one format.',
  'Include Email Status. Missing verification or unconfirmed MX keeps leads out of campaign files.',
  'Files are processed by the bot. Only domains are queried for MX. For local processing, use the web auditor.',
  'Free · 100 rows per file and 3 text checks per UTC day.',
  'Privacy: '+AUDITOR_URL+'/privacy',
  '🌐 '+AUDITOR_URL,
].join('\n');

function json(statusCode, body, headers = {}) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff', ...headers },
    body: JSON.stringify(body),
  };
}

function ephemeral(message, status = 200, headers) {
  return json(status, { response_type: 'ephemeral', text: message }, headers);
}

function signedBySlack(headers, body, secret) {
  const timestamp = headers['x-slack-request-timestamp'];
  const signature = headers['x-slack-signature'];
  if (typeof timestamp !== 'string' || !/^\d{1,12}$/.test(timestamp)) return false;
  if (typeof signature !== 'string' || !/^v0=[a-f0-9]{64}$/.test(signature)) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
  const expected = createHmac('sha256', secret).update(`v0:${timestamp}:`).update(body).digest();
  return timingSafeEqual(expected, Buffer.from(signature.slice(3), 'hex'));
}

// Only forward signed direct file messages. The background function rechecks
// Slack's signature and fetches the bytes itself. Slash commands have no files.
export function fileMessage(payload) {
  const message = payload?.event;
  if (payload?.type!=='event_callback' || message?.type!=='message' || message.bot_id ||
      message.channel_type!=='im' || !/^D[A-Z0-9]+$/.test(message.channel) ||
      !/^[UW][A-Z0-9]+$/.test(message.user) || !/^T[A-Z0-9]+$/.test(payload.team_id) ||
      (message.subtype && message.subtype!=='file_share') || !Array.isArray(message.files)) return null;
  return message.files.some(file=>/^F[A-Z0-9]+$/.test(file?.id)) ? message : null;
}

export function verifiedRequest(event) {
  const headers = Object.fromEntries(Object.entries(event.headers ?? {}).map(([key,value])=>[key.toLowerCase(),value]));
  const secret = process.env.SLACK_SIGNING_SECRET?.trim();
  if (!secret || typeof event.body!=='string' || Buffer.byteLength(event.body)>1024*1024) return null;
  const body = event.isBase64Encoded ? Buffer.from(event.body,'base64').toString('utf8') : event.body;
  return signedBySlack(headers,body,secret) ? {body,headers} : null;
}

async function enqueue(payload,body,headers) {
  if (payload.type==='url_verification') return typeof payload.challenge==='string' && payload.challenge.length
    ? json(200,{challenge:payload.challenge}) : json(400,{ok:false});
  if (!fileMessage(payload)) return json(200,{ok:true});
  if (!process.env.SLACK_BOT_TOKEN?.trim()) return json(503,{ok:false});
  // Never build the destination from the incoming Host header.
  const origin = new URL(process.env.CYBERLEAD_BOT_ORIGIN || process.env.DEPLOY_URL || process.env.URL);
  if (origin.protocol!=='https:' || origin.username || origin.password || origin.port || !origin.hostname.endsWith('.netlify.app')) return json(503,{ok:false});
  const result = await fetch(new URL('/.netlify/functions/slack-files-background',origin),{
    method:'POST',body,redirect:'error',signal:AbortSignal.timeout(1900),
    headers:{
      'content-type':'application/json',
      'x-slack-signature':headers['x-slack-signature'],
      'x-slack-request-timestamp':headers['x-slack-request-timestamp'],
    },
  });
  return json(result.status===202?200:503,{ok:result.status===202});
}

const escape = text => text.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('\x60','’');
export const handler = async (event, context) => {
  if (event.httpMethod!=='POST') return ephemeral('Use POST for Slack slash commands.',405,{Allow:'POST'});
  if (!process.env.SLACK_SIGNING_SECRET?.trim()) return ephemeral('Slack signing secret missing.',503);
  const request = verifiedRequest(event);
  if (!request) return ephemeral('Invalid Slack request signature.',401);
  const {headers,body} = request;
  const type = typeof headers['content-type']==='string' ? headers['content-type'].split(';')[0].trim().toLowerCase() : '';
  if (type==='application/json') {
    let payload;
    try { payload = JSON.parse(body); } catch { return json(400,{ok:false}); }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return json(400,{ok:false});
    try { return await enqueue(payload,body,headers); }
    catch { return json(503,{ok:false}); }
  }
  if (type!=='application/x-www-form-urlencoded') return ephemeral('Unsupported Slack payload.',415);
  const fields = new URLSearchParams(body);
  if (fields.get('ssl_check')==='1') return json(200,{ok:true});
  const text = fields.get('text')?.trim() || '';
  const slash = fields.get('command') || '/cyberlead';
  const cmd = command(slash==='/cyberlead' ? text : slash+' '+text);
  const id = fields.get('user_id'), team = fields.get('team_id');
  if (!/^[UW][A-Z0-9]+$/.test(id ?? '') || !/^T[A-Z0-9]+$/.test(team ?? '')) return ephemeral('Slack user and workspace are required.',400);
  const user = account(event,'slack',team+':'+id,fields.get('trigger_id')||headers['x-slack-signature']);
  let tier = 'Free';
  try {
    if (!cmd.name || ['help','csv'].includes(cmd.name)) return ephemeral(watermark(HELP,await user.tier()));
    // Overlap the account read with DNS to stay within Slack's response window.
    let result;
    if (cmd.name==='dns') {
      [tier,result] = await Promise.all([user.tier(),execute(cmd,user)]);
    } else if (cmd.name==='auth') {
      result = await execute(cmd,user);
      tier = await user.tier();
    } else {
      tier = await user.tier();
      result = await execute(cmd,user,tier);
    }
    const report = '\x60\x60\x60'+escape(result)+'\x60\x60\x60';
    if (cmd.name!=='dns') return ephemeral(watermark(report,tier));
    return json(200,{response_type:'in_channel',text:watermark(report+'\n🌐 <'+AUDITOR_URL+
      '|Full CSV audit> · <'+AUDITOR_URL+'/#pricing|Order verified leads or Instantly/DNS setup>',tier)});
  } catch (error) {
    return ephemeral(watermark(error instanceof InputError ? error.message : 'Service temporarily unavailable. Please retry.',tier));
  }
};
