import { fileMessage, verifiedRequest } from './slack.js';
import { account, watermark } from '../lib/bot-access.js';
import { auditUpload, checkFile, InputError } from '../lib/bot-engine.js';

const token = () => 'Bearer '+process.env.SLACK_BOT_TOKEN.trim();
async function slack(method, fields, form=false) {
  const response = await fetch('https://slack.com/api/'+method,{
    method:'POST', redirect:'error', signal:AbortSignal.timeout(10000),
    headers:{Authorization:token(), 'Content-Type':form?'application/x-www-form-urlencoded':'application/json; charset=utf-8'},
    body:form ? new URLSearchParams(fields) : JSON.stringify(fields),
  });
  const data = await response.json();
  if (!response.ok || !data.ok) throw new Error('Slack request failed');
  return data;
}

async function prepare({name,bytes}) {
  const upload = await slack('files.getUploadURLExternal',{filename:name,length:String(bytes.length)},true);
  const url = new URL(upload.upload_url);
  if (url.origin!=='https://files.slack.com') throw new Error('Invalid upload host');
  const result = await fetch(url,{
    method:'POST',redirect:'error',headers:{'Content-Type':'application/octet-stream'},
    signal:AbortSignal.timeout(15000), body:bytes,
  });
  if (!result.ok) throw new Error('Slack upload failed');
  return {id:upload.file_id,title:name};
}

export const handler = async event => {
  if (event.httpMethod!=='POST') return {statusCode:405};
  const request = verifiedRequest(event);
  if (!request) return {statusCode:401};
  let payload;
  try { payload = JSON.parse(request.body); }
  catch { return {statusCode:400}; }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return {statusCode:400};
  const message = fileMessage(payload);
  if (!message) return {statusCode:200};
  if (!process.env.SLACK_BOT_TOKEN?.trim()) return {statusCode:503};
  const {channel,user:sender} = message;
  const reply = text=>slack('chat.postMessage',{channel,text,unfurl_links:false,unfurl_media:false});
  const user = account(event,'slack',payload.team_id+':'+sender,payload.event_id);
  let tier = 'Free';
  try {
    tier = await user.tier();
    if (message.files.length!==1) throw new InputError('Send one CSV at a time.');
    const fileId = message.files[0].id;
    if (!await user.claimFile(payload.event_id+':'+fileId)) return {statusCode:200};
    const {file} = await slack('files.info',{file:fileId},true);
    if (file.id!==fileId || file.user!==sender || file.is_external) {
      throw new InputError('Please attach your own CSV directly in this conversation.');
    }
    checkFile(file);
    const url = new URL(file.url_private_download || file.url_private);
    if (url.origin!=='https://files.slack.com') throw new Error('Invalid download host');
    const result = await auditUpload(url,{Authorization:token()},tier,message.text);
    const report = watermark('\x60\x60\x60'+result.summary+'\x60\x60\x60',tier);
    if (!result.files.length) await reply(report);
    else {
      const files = await Promise.all(result.files.map(prepare));
      await slack('files.completeUploadExternal',{files,channel_id:channel,initial_comment:report});
    }
  } catch (error) {
    try {
      await reply(watermark(error instanceof InputError ? error.message :
        'Could not process this upload. Please send the CSV again or use the web auditor.',tier));
    } catch {
      // Keep file names, tokens and upload URLs out of the function log.
      console.error('Slack file reply could not be delivered.');
      return {statusCode:502};
    }
  }
  return {statusCode:200};
};
