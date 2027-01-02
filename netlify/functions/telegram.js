import { timingSafeEqual } from 'node:crypto';
import { account, watermark } from '../lib/bot-access.js';
import { auditUpload, checkFile, command, execute, InputError } from '../lib/bot-engine.js';

const HELP = [
  'Добавьте Email Status с результатом проверки. Без подтверждения или проверенной MX-записи контакт останется на ручной проверке.',
  'Отправьте CSV-файл в личном чате. Укажите Instantly или Smartlead в подписи, либо получите оба формата.',
  'Файл обрабатывается на сервере бота. Для проверки MX используются только домены. Для локальной обработки откройте веб-аудитор.',
  '/check текст письма или опенер',
  '/order описание задачи — отправить заявку инженеру из личного чата',
  '/dns example.com [селектор DKIM]',
  '/auth ключ лицензии',
  'Конфиденциальность: https://cyberlead.netlify.app/privacy',
  'Free · 100 строк на файл и 3 проверки текста в сутки (UTC).',
].join('\n');

const AUDITOR_URL = 'https://cyberlead.netlify.app';
const WELCOME = '👋 <b>Добро пожаловать в CyberLead AI!</b>\n\nЯ помогу проверить техническую готовность вашего домена к холодным B2B-рассылкам (MX, SPF, DMARC) и собрать базу целевых ЛПР в США/Европе.\n\nВыберите действие ниже или просто отправьте мне любой домен (например: <code>stripe.com</code>):';
const DOMAIN_PROMPT = '🔍 Введите и отправьте домен, например <code>example.com</code>.';
const SERVICES = '📦 <b>Услуги CyberLead AI под ключ:</b>\n\n1️⃣ <b>База 500 проверенных ЛПР (США/ЕС)</b> — от 9 900 ₽ ($99)\nПарсинг через Apollo + Prospeo, верификация email, обогащение и AI-опенеры в Clay.\n\n2️⃣ <b>Настройка мультидоменной инфраструктуры + Instantly</b> — от 14 900 ₽ ($249)\nДомены, MX, SPF, DKIM, DMARC, прогрев и запуск кампании.\n\n✍️ В личном чате отправьте <code>/order описание задачи</code>. Инженер получит текст заявки, ваш username и ID чата. Не включайте ключи или данные клиентов.';
const ACCEPTED = '✅ <b>Заявка принята!</b> Свяжемся с вами в ближайшее время.';

const MENU = { inline_keyboard: [
  [{ text: '🔍 Проверить DNS домена', callback_data: 'check_dns' }],
  [
    { text: '🎯 Заказать B2B-базу (США/ЕС)', callback_data: 'order_leads' },
    { text: '⚙️ Настройка Instantly/DNS', callback_data: 'order_setup' },
  ],
  [{ text: '🌐 Открыть веб-аудитор CSV', url: AUDITOR_URL }],
] };
const REPORT_MENU = { inline_keyboard: [
  [{ text: '🛠 Заказать настройку под ключ', callback_data: 'order_setup' }],
  [{ text: '🌐 Проверить CSV-базу', url: AUDITOR_URL }],
] };

const htmlEscape = (value) => String(value)
  .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

async function telegramRequest(method, payload) {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  const response = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST',
    ...(payload instanceof FormData ? { body:payload } :
      {headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}),
    signal: AbortSignal.timeout(payload instanceof FormData ? 12000 : 4500),
    redirect: 'error',
  });
  const result = await response.json();
  if (!response.ok || result.ok !== true) {
    throw new Error('Telegram API request failed');
  }
  return result.result;
}

function sendMessage(chatId, text, replyMarkup) {
  return telegramRequest('sendMessage', {
    chat_id: chatId,
    text,
    parse_mode: 'HTML',
    disable_web_page_preview: true,
    link_preview_options: { is_disabled: true },
    ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
  });
}

function matchesSecret(expected, supplied) {
  if (!expected) return false;
  if (typeof supplied !== 'string' || supplied.length > 256) return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(supplied);
  return a.length === b.length && timingSafeEqual(a, b);
}

function parseUpdate(body) {
  if (Buffer.isBuffer(body)) body = body.toString('utf8');
  if (typeof body === 'string') body = JSON.parse(body);
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new TypeError('Expected a JSON object');
  return body;
}

async function sendAudit(chatId, message, tier) {
  const doc = message.document;
  checkFile({name:doc.file_name, size:doc.file_size});
  const file = await telegramRequest('getFile',{file_id:doc.file_id});
  const path = file?.file_path;
  if (!path || !/^[\w./-]+$/.test(path) || path.includes('..')) throw new Error('Invalid file path');
  const {summary,files} = await auditUpload('https://api.telegram.org/file/bot'+process.env.TELEGRAM_BOT_TOKEN.trim()+'/'+path,{},tier,message.caption);
  await sendMessage(chatId,watermark('<pre>'+htmlEscape(summary)+'</pre>',tier));
  for (const file of files) {
    const form = new FormData();
    form.set('chat_id',String(chatId));
    form.set('document',new Blob([file.bytes],{type:'text/csv;charset=utf-8'}),file.name);
    await telegramRequest('sendDocument',form);
  }
}

function hasChatId(chatId) {
  return Number.isSafeInteger(chatId) && chatId !== 0;
}

async function handleCallback(callback) {
  const chatId = callback.message?.chat?.id;
  const text = callback.data === 'check_dns' ? DOMAIN_PROMPT
    : ['order_leads', 'order_setup'].includes(callback.data) ? SERVICES : '';
  // An expired callback must not prevent a new reply from reaching the chat.
  const acknowledgement = typeof callback.id === 'string'
    ? telegramRequest('answerCallbackQuery', { callback_query_id: callback.id }).catch(() => {})
    : Promise.resolve();
  await Promise.all([
    acknowledgement,
    text && hasChatId(chatId) ? sendMessage(chatId, text) : Promise.resolve(),
  ]);
}

async function forwardLead(adminChatId, chatId, sender, text) {
  const username = typeof sender?.username === 'string' && /^[a-z0-9_]{1,32}$/i.test(sender.username)
    ? '@' + sender.username : 'не указан';
  const header = `📩 <b>Новая заявка CyberLead AI</b>\nПользователь: ${htmlEscape(username)}\nChat ID: <code>${chatId}</code>\n\n`;
  // Keep each outbound Telegram message below its length limit, including the header.
  for (const chunk of text.match(/[\s\S]{1,1800}/gu) ?? []) {
    await sendMessage(adminChatId, header + htmlEscape(chunk));
  }
}

async function handleMessage(message, adminChatId, event, updateId) {
  const chatId = message.chat?.id;
  if (!hasChatId(chatId) || message.from?.is_bot) return;
  const text = typeof message.text==='string' ? message.text.trim() : '';
  if ((!text && !message.document) || text.length>8192) return;
  const privateChat = message.chat.type==='private' && message.from?.id===chatId;
  const cmd = command(text);
  const isStart = /^\/start(?:@Cyberlead_audit_bot)?(?:\s|$)/i.test(text);
  const order = text.match(/^\/order(?:@Cyberlead_audit_bot)?(?:\s+([\s\S]+))?$/i);
  const needsPrivate = message.document || order || (cmd.name && !['dns','help','csv'].includes(cmd.name));
  if (needsPrivate && !privateChat) return sendMessage(chatId,'Проверяйте файлы, текст и ключи только в личном чате с ботом.');
  const user = account(event,'tg',message.from?.id ?? chatId,updateId ?? message.message_id);
  let tier = 'Free';
  try {
    if (privateChat) tier = await user.tier();
    if (message.document) {
      if (!await user.claimFile(updateId ?? message.message_id)) return;
      return await sendAudit(chatId,message,tier);
    }
    if (isStart || ['help','csv'].includes(cmd.name)) {
      return sendMessage(chatId,watermark((isStart ? WELCOME+'\n\n' : '')+HELP,tier),MENU);
    }
    if (cmd.name) {
      const result = await execute(cmd,user,tier);
      if (cmd.name==='auth') tier = await user.tier();
      return sendMessage(chatId,watermark('<pre>'+htmlEscape(result)+'</pre>',tier),cmd.name==='dns'?REPORT_MENU:undefined);
    }
    if (order) {
      if (!order[1] || /\bCL-(PRO|AGENCY)-/i.test(text)) return sendMessage(chatId,SERVICES);
      await forwardLead(adminChatId,chatId,message.from,order[1].trim());
      return sendMessage(chatId,ACCEPTED);
    }
    if (privateChat) return sendMessage(chatId,'Текст не пересылался. Используйте /check для проверки текста или /order для заявки. Для проверки DNS отправьте домен.');
  } catch (error) {
    const msg = error instanceof InputError ? error.message : 'Не удалось завершить проверку. Повторите попытку позже.';
    return sendMessage(chatId,watermark(htmlEscape(msg),tier));
  }
}

function json(statusCode, ok) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff' },
    body: JSON.stringify({ ok }),
  };
}

export const handler = async (event, context) => {
  if (event.httpMethod !== 'POST') return json(405, false);
  const { TELEGRAM_BOT_TOKEN, ADMIN_CHAT_ID, TELEGRAM_WEBHOOK_SECRET } = process.env;
  if (!TELEGRAM_BOT_TOKEN?.trim() || !/^[A-Za-z0-9_-]{1,256}$/.test(TELEGRAM_WEBHOOK_SECRET?.trim() || '') || !ADMIN_CHAT_ID?.trim()) return json(503, false);
  const suppliedSecret = Object.entries(event.headers ?? {})
    .find(([name]) => name.toLowerCase() === 'x-telegram-bot-api-secret-token')?.[1];
  if (!matchesSecret(TELEGRAM_WEBHOOK_SECRET?.trim(), suppliedSecret)) {
    return json(403, false);
  }
  // Webhooks contain metadata only. File bytes have their own bounded download.
  if (typeof event.body === 'string' && Buffer.byteLength(event.body)>1024*1024) return json(413,false);
  let update;
  try {
    const body = event.isBase64Encoded ? Buffer.from(event.body, 'base64') : event.body;
    update = parseUpdate(body);
  } catch {
    return json(400, false);
  }
  try {
    if (update.callback_query) await handleCallback(update.callback_query);
    else if (update.message) await handleMessage(update.message, ADMIN_CHAT_ID?.trim(), event, update.update_id);
    return json(200, true);
  } catch {
    // Fetch errors can contain the token-bearing URL, so keep logs free of error details and chat data.
    console.error('Telegram webhook could not deliver the reply.');
    return json(502, false);
  }
};
