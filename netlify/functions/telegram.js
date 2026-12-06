import { timingSafeEqual } from 'node:crypto';
import { Resolver } from 'node:dns/promises';

const AUDITOR_URL = 'https://cyberlead.netlify.app';
const WELCOME = '👋 <b>Добро пожаловать в CyberLead AI!</b>\n\nЯ помогу проверить техническую готовность вашего домена к холодным B2B-рассылкам (MX, SPF, DMARC) и собрать базу целевых ЛПР в США/Европе.\n\nВыберите действие ниже или просто отправьте мне любой домен (например: <code>stripe.com</code>):';
const DOMAIN_PROMPT = '🔍 Введите и отправьте домен, например <code>example.com</code>.';
const SERVICES = '📦 <b>Услуги CyberLead AI под ключ:</b>\n\n1️⃣ <b>База 500 проверенных ЛПР (США/ЕС)</b> — от 9 900 ₽ ($99)\nПарсинг через Apollo + Prospeo, верификация email, обогащение и AI-опенеры в Clay.\n\n2️⃣ <b>Настройка мультидоменной инфраструктуры + Instantly</b> — от 14 900 ₽ ($249)\nДомены, MX, SPF, DKIM, DMARC, прогрев и запуск кампании.\n\n✍️ Напишите ваш <b>@username</b> и краткую задачу в следующем сообщении — я передам заявку инженеру.';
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
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(4500),
    redirect: 'error',
  });
  if (!response.ok || (await response.json()).ok !== true) {
    throw new Error('Telegram API request failed');
  }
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
  if (!expected) return true;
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

function normalizeDomain(text) {
  const domain = text.trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/+$/, '');
  if (domain.length > 253 || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) return '';
  return domain.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    ? domain : '';
}

async function lookup(query) {
  try {
    return { records: await query(), unavailable: false };
  } catch (error) {
    return { records: [], unavailable: !['ENODATA', 'ENOTFOUND'].includes(error?.code) };
  }
}

function mxProvider(exchange) {
  const host = exchange.toLowerCase().replace(/\.$/, '');
  const belongsTo = (suffix) => host === suffix || host.endsWith('.' + suffix);
  if (belongsTo('google.com') || belongsTo('googlemail.com')) return 'Google Workspace';
  if (belongsTo('outlook.com')) return 'Microsoft 365';
  if (belongsTo('yandex.net')) return 'Yandex';
  return 'Собственный MX / шлюз';
}

function describeMx(answer) {
  if (answer.unavailable) return { status: 'unknown', text: '⚠️ <b>MX:</b> DNS-запрос не завершился. Повторите проверку.' };
  if (answer.records.length === 1 && answer.records[0].priority === 0 && ['', '.'].includes(answer.records[0].exchange)) {
    return { status: 'missing', text: '❌ <b>MX:</b> Null MX. Домен явно не принимает входящие письма.' };
  }
  const hosts = answer.records.filter(({ exchange }) => exchange && exchange !== '.')
    .sort((a, b) => a.priority - b.priority);
  if (!hosts.length) return { status: 'missing', text: '❌ <b>MX:</b> явные записи не найдены. Проверьте настройку входящей почты.' };
  const providers = [...new Set(hosts.map(({ exchange }) => mxProvider(exchange)))].join(', ');
  const names = hosts.slice(0, 4).map(({ priority, exchange }) => `<code>${priority} ${htmlEscape(exchange)}</code>`);
  if (hosts.length > names.length) names.push(`+ ещё ${hosts.length - names.length}`);
  return { status: 'ok', text: `✅ <b>MX:</b> ${providers}\n${names.join(', ')}` };
}

function describeTxt(answer, type) {
  if (answer.unavailable) return { status: 'unknown', text: `⚠️ <b>${type}:</b> DNS-запрос не завершился. Повторите проверку.` };
  const spf = type === 'SPF';
  const version = spf ? /^v=spf1(?:\s|$)/i : /^v=DMARC1(?:\s*;|$)/i;
  const records = answer.records.map((chunks) => chunks.join('').trim()).filter((record) => version.test(record));
  if (!records.length) return { status: 'missing', text: `❌ <b>${type}:</b> запись не найдена.` };
  if (records.length > 1) return { status: 'warning', text: `⚠️ <b>${type}:</b> найдено несколько записей. Проверьте конфигурацию.` };
  if (spf) return { status: 'ok', text: '✅ <b>SPF:</b> найдена запись <code>v=spf1</code>.' };
  const policy = records[0].match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\s*(?:;|$)/i)?.[1].toLowerCase();
  if (!policy) return { status: 'warning', text: '⚠️ <b>DMARC:</b> запись найдена, но политика <code>p=</code> отсутствует или некорректна.' };
  if (policy === 'none') return { status: 'warning', text: '⚠️ <b>DMARC:</b> <code>p=none</code> — режим мониторинга.' };
  return { status: 'ok', text: `✅ <b>DMARC:</b> <code>p=${policy}</code>.` };
}

async function auditDomain(domain) {
  const resolver = new Resolver({ timeout: 2000, tries: 2 });
  const [mx, spf, dmarc] = await Promise.all([
    lookup(() => resolver.resolveMx(domain)),
    lookup(() => resolver.resolveTxt(domain)),
    lookup(() => resolver.resolveTxt('_dmarc.' + domain)),
  ]);
  const checks = [describeMx(mx), describeTxt(spf, 'SPF'), describeTxt(dmarc, 'DMARC')];
  let verdict = '✅ Основные DNS-записи найдены. Перед запуском проверьте DKIM и аутентификацию по заголовкам тестового письма.';
  if (checks.some(({ status }) => status === 'missing')) {
    verdict = '❌ Базовая DNS-проверка не пройдена. Проверьте отсутствующие записи перед запуском.';
  } else if (checks.some(({ status }) => status !== 'ok')) {
    verdict = '⚠️ Готовность подтверждена частично. Разберите предупреждения и повторите проверку перед запуском.';
  }
  return [`🔍 <b>DNS-аудит</b> · <code>${htmlEscape(domain)}</code>`, ...checks.map(({ text }) => text),
    '<b>Вердикт</b>\n' + verdict, 'DNS-аудит не прогнозирует попадание писем во входящие.'].join('\n\n');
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

async function handleMessage(message, adminChatId) {
  const chatId = message.chat?.id;
  if (!hasChatId(chatId) || typeof message.text !== 'string' || message.text.length > 8192) return;
  const text = message.text.trim();
  if (!text) return;
  if (/^\/start(?:@Cyberlead_audit_bot)?(?:\s|$)/i.test(text)) {
    await sendMessage(chatId, WELCOME, MENU);
    return;
  }
  if (text.startsWith('/')) {
    await sendMessage(chatId, DOMAIN_PROMPT);
    return;
  }
  const domain = normalizeDomain(text);
  if (domain) {
    await sendMessage(chatId, await auditDomain(domain), REPORT_MENU);
    return;
  }
  if (text.startsWith('@') || /\s/.test(text) || text.length > 20) {
    if (message.chat?.type && message.chat.type !== 'private') return;
    if (adminChatId) await forwardLead(adminChatId, chatId, message.from, text);
    await sendMessage(chatId, ACCEPTED);
    return;
  }
  await sendMessage(chatId, DOMAIN_PROMPT);
}

function json(statusCode, ok) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ok }),
  };
}

export const handler = async (event, context) => {
  if (event.httpMethod !== 'POST') return json(200, true);
  const { TELEGRAM_BOT_TOKEN, ADMIN_CHAT_ID, TELEGRAM_WEBHOOK_SECRET } = process.env;
  const suppliedSecret = Object.entries(event.headers ?? {})
    .find(([name]) => name.toLowerCase() === 'x-telegram-bot-api-secret-token')?.[1];
  if (!matchesSecret(TELEGRAM_WEBHOOK_SECRET?.trim(), suppliedSecret)) {
    return json(403, false);
  }
  if (!TELEGRAM_BOT_TOKEN?.trim()) return json(503, false);
  let update;
  try {
    const body = event.isBase64Encoded ? Buffer.from(event.body, 'base64') : event.body;
    update = parseUpdate(body);
  } catch {
    return json(400, false);
  }
  try {
    if (update.callback_query) await handleCallback(update.callback_query);
    else if (update.message) await handleMessage(update.message, ADMIN_CHAT_ID?.trim());
    return json(200, true);
  } catch {
    // Fetch errors can contain the token-bearing URL, so keep logs free of error details and chat data.
    console.error('Telegram webhook could not deliver the reply.');
    return json(502, false);
  }
};
