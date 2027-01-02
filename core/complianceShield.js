import rules from './rules/complianceRules.json' with { type: 'json' };
import { mxResult, isMailHost } from './dns.js';
export { rules };

const risk = rules.riskPercent;
const roles = new Set(('info support sales admin contact hello office help team billing marketing careers hr jobs ' +
  'enquiries inquiries accounts service reception noreply donotreply webmaster postmaster abuse privacy security legal press operations').split(' '));

export function cleanText(value) {
  return value.replace(/(?:\p{Extended_Pictographic}|\p{Emoji_Modifier}|\p{Regional_Indicator}|\uFE0F|\u200D|[\u200B\uFEFF])/gu, '')
    .replace(/\s+/g, ' ').trim();
}

export function personalProfile(value) {
  if (!value || /\s/.test(value)) return '';
  try {
    const url = new URL(/^https?:\/\//i.test(value) ? value : 'https://' + value);
    if (!/(^|\.)linkedin\.com$/i.test(url.hostname) || url.username || url.password || url.port) return '';
    const match = url.pathname.match(/^\/(in|pub|sales\/people|sales\/lead)\/([^/]+)/i);
    if (!match) return '';
    const type = match[1].toLowerCase();
    const slug = decodeURIComponent(match[2]).split(',')[0];
    if (!slug || /[\\/\s?#{}]/.test(slug)) return '';
    const path = type === 'pub' ? url.pathname.replace(/\/+$/, '') : '/' + type + '/' + encodeURIComponent(slug);
    return 'https://www.linkedin.com' + path;
  } catch { return ''; }
}

export function importedMX(value) {
  if (!value) return null;
  if (/^(?:0\s+\.|null mx|nxdomain|no mx)$/i.test(value)) {
    return { status: /^nxdomain$/i.test(value) ? 'nxdomain' : /^no mx$/i.test(value) ? 'missing' : 'null', imported: true };
  }
  const records = value.trim().toLowerCase().split(/[,;\n]/).map(item => {
    const host = item.trim();
    return /^\d+\s/.test(host) ? host : '10 ' + host;
  });
  return { ...mxResult({ status:'ok', records }), imported:true };
}

export function mxCandidate(row) {
  return Boolean(row.emailDomain && ['Ready','Manual Review'].includes(row.status) &&
    !row.consentBlocked && !row.signals?.blocked);
}

export function validMX(mx) {
  return mx?.status === 'found' && Array.isArray(mx.hosts) && mx.hosts.length > 0 &&
    mx.hosts.every(isMailHost);
}

// Coverage is based on the entire import, not just the selected export segment.
// Imported MX labels are routing hints, not successful live DNS checks.
export function readiness(rows, copy, held = false) {
  let ready = 0, checked = 0, verified = 0;
  let cleanCopy = Boolean(copy?.words && copy.words < 90 && copy.score === 0 && !copy.issues?.length);
  for (const row of rows) {
    if (!safeCampaignRow(row)) continue;
    ready++;
    if (row.verified) verified++;
    if (row.mx && !row.mx.imported) checked++;
    if (row.spamRisk > 0) cleanCopy = false;
  }
  const points = (cleanCopy ? 60 : 45) * ready + 15 * verified + 25 * checked;
  const score = held || !rows.length ? 0 : Math.floor(points / rows.length);
  return { ready, checked, verified, cleanCopy, score };
}

// Inspect every source column. Changing the visible mapping cannot erase a veto.
const normalize = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g, '');
const vendors = /(?:hubspot|salesforce|mailchimp|pipedrive|prospeo|apollo(?:io)?|zerobounce|neverbounce|hunter(?:io)?|snov(?:io)?|millionverifier|reoon|kickbox|(?:use)?bouncer(?=$|email|status|result|verification)|debounce(?:io)?|clearout|briteverify|emaillistverify|^zb)/g;
const negative = new Set(['invalid','undeliverable','hardbounce','hardbounced','bounced','mailboxnotfound',
  'donotmail','donotcontact','donotemail','dnc','dne','spamtrap','abuse','disposable','unsubscribed','unsubscribe',
  'optout','optedout','suppressed','complained','blocked','blacklisted','invalidemail','spamcomplaint',
  'unsubscribedfromallemail','unsubscribedfromallemails','hasoptedoutofemail','hasoptedofemail','optedoutofemail',
  'rolebased','rolebasedemail','rolebasedaddress','rolemailbox','roleaccount']);
const positive = new Set(['valid','verified','deliverable','safe','ok']);
const permittedStatus = new Set([...positive,'active','subscribed']);
// Normalization for denials can be aggressive. Positive evidence must match the
// complete field: deleting arbitrary Unicode or punctuation could turn it into "valid".
const statusText = value => String(value ?? '').normalize('NFKC').trim().toLowerCase();
const yes = new Set(['yes','y','true','1','on','x']);
const no = new Set(['no','n','false','0','off','none']);
const catchAllToken = token => /^(?:catch|accept)all(?:domain)?$/.test(token);
const consentVeto = /^(?:unsubscrib|optout|optedout|hasopted|donotmail|donotcontact|donotemail|dnc|dne|suppressed)/;
const consentClear = new Set(['subscribed','optedin','optin','clear','clean','ok','allowed','contactable','notlisted']);
const subscriptionOK = new Set(['y','on','allowed','permitted','subscribed','optedin','optin','doubleoptin','singleoptin','active','confirmed','granted','given','yes','true','1']);
const subscriptionOff = new Set(['n','off','denied','refused','disallowed','notallowed','notpermitted','notsubscribed','neversubscribed','notoptedin','revoked','withdrawn','no','false','0']);
const withdrawn = new Set(['notsubscribed','neversubscribed','notoptedin','revoked','withdrawn']);
const words = { 'да': 'yes', 'нет': 'no' };
const flagToken = value => {
  const text = statusText(value);
  return Object.hasOwn(words,text) ? words[text] : text.replace(/[\s_-]+/g,'');
};
const blank = value => !value || /^(?:[-–—]+|n\/?a|null)$/i.test(value);
const denied = value => /^(?:not|never|no)[\s_-]*(?:(?:on|in)[\s_-]*)?(?:the[\s_-]*)?(?:unsub(?:scribed?)?|opt(?:ed)?[\s_-]*out|suppressed|dnc|do[\s_-]*not[\s_-]*(?:contact|email|mail))(?:[\s_-]*list)?$/i.test(value);

// Free text can veto a contact but cannot establish verification.
const labelColumn = /^(?:contact|person|lead|prospect|crm)*(?:tags?|labels?|lists?|listname)$|^(?:email|lead|contact|last|latest)*(?:reply|response)(?:type|category|label|outcome|result)?$|^(?:contact|lead|email|reply)?(?:sentiment|disposition|outcome)$|^(?:exclusion|removal|rejection|suppression|contact|lead)?reason$|^(?:contact|lead)?lifecyclestage$/;
// Check individual labels so a negative assertion never clears a second veto.
// Collapse separators for compound words, but preserve words in free text.
const clearLabel = /^(?:(?:not|no|never)(?:a|on|in|onthe)?(?:unsubscribe[d]?|unsub|opt(?:ed)?out|block(?:ed)?|blacklisted|complaints?|spam(?:complaints?)?|(?:hard|soft)?bounces?|suppressed|dnc)(?:list)?|неотписался|неотписалась)$/u;
// "Last opened" and "scheduled on Tuesday" contain stop/dont only after
// joining words. Keep explicit commands, including spaced and CRM spellings.
const stopCommand = /(?:^| )(?:(?:please|pls)?(?:stop|dont|do *not)|(?:s *t *o *p|d *o *n *(?:o *)?t)(?: |$))/;
const stopTag = /(?:stop|dont|donot)(?:contact|email|mail|send|outreach|notif|write)/;
// A revoked permission can be reported either as a Boolean CRM column or
// as its own tag. Keep the scope anchored to avoid consuming SMS-only flags.
const permissionVeto = /^(?:(?:consent|permission|optin)(?:revoked|withdrawn|withdrawal|denied|refused|declined)|(?:revoked|withdrawn|denied)(?:email)?(?:consent|permission)|no(?:email|marketing)?(?:consent|permission)|notoptedin)(?:at|on|date|today|yesterday|\d+)?$/;
const refusal = /^(?:nocontact|noemail|objectionto(?:direct)?marketing|stoplist|stopped|pleasestop)$/;
function riskLabels(value) {
  const text = statusText(value).replace(/[\u200B-\u200D\uFEFF'’]/gu,'');
  let risk = '', consent = '', complaint = false;
  for (const raw of text.split(/[;,|/\r\n[\]"]+/)) {
    const part = raw.replace(/[^\p{L}\p{N}]+/gu,' ').trim();
    if (!part || denied(part)) continue;
    const token = part.replaceAll(' ','');
    if (clearLabel.test(token)) continue;
    if (/spam|complain|abuse|жалоб|спам/.test(token)) complaint = true;
    if (negative.has(token)) {
      if (consentVeto.test(token)) consent = token;
      else risk ||= token;
      continue;
    }
    if (refusal.test(token) || permissionVeto.test(token.replace(scope,'')) ||
        stopTag.test(part) || stopCommand.test(part.replace(/\bone stop shop\b/g,' ')) ||
        /unsub|opt(?:ed)?out|remov|takemeoff|blacklist|suppres|отпис|неписать|несвязыв|небеспокои|неконтакт|отказотрассыл/.test(token) ||
        /(?:^| )dnc(?: |$)/.test(part)) consent = 'unsubscribed';
    if (/spamtrap/.test(token)) risk ||= 'spamtrap';
    else if (/spam|complain|жалоб|спам/.test(token)) risk ||= 'spamcomplaint';
    else if (/bounce/.test(token)) risk ||= 'bounced';
    else if (/invalid|undeliverable/.test(token)) risk ||= 'invalid';
    else if (/block(?!chain)|gdpr|блокир/.test(token)) risk ||= 'blocked';
    else {
      const match = unsafePart.exec(part);
      if (match) risk ||= normalize(match[1]);
    }
  }
  return {veto:consent || risk, complaint};
}

// Columns outside the known schemas can still carry a denial. A complete label
// excludes the contact. A denial inside longer text only requires review.
const denialHint = /consent|permission|objection|no[\s_-]*(?:contact|email)|stop|remov|unsub|opt|not|n[’']t|dnc|dne|suppres|invalid|undeliver|bounce|spam|abuse|complain|block|blacklist|dispos|mailbox|role|withdrawn|revoked|отпис|не\s/i;
const denialPhrase = /unsubscrib|\bopt(?:ed|ing)?[\s_-]*out\b|\b(?:do[\s_-]*not|don[’']?t)[\s_-]*(?:contact|e?-?mail)|отпис|не\s+(?:писать|беспокоить|связываться)/iu;
const unscanned = /phone|mobile|sms|call|whatsapp|url|link|website|domain|name|company|title|address|city|country|street|opener|icebreaker|personali[sz]|firstline|openingline|subject|snippet|template|message|body|keyword|technolog|industry/;
const identity = new Set(['email','emails','first','last','surname','account','organization','employer','position','role','headline','id']);
function strayDenial(value) {
  if (!value || !denialHint.test(value)) return null;
  let review = false;
  for (const raw of statusText(value).split(/[;,|/\r\n]+/)) {
    const part = raw.replace(/[^\p{L}\p{N}]+/gu,' ').trim();
    const token = part.replaceAll(' ','');
    if (!token || denied(part) || clearLabel.test(token)) continue;
    if (negative.has(token)) return { veto:token };
    if (refusal.test(token) || permissionVeto.test(token.replace(scope,'')) ||
        /^(?:stop|stopsending|removeme|stopemailingme)$/.test(token)) return { veto:'unsubscribed' };
    if (withdrawn.has(token) || /^(?:отписан[аоы]?|отписал(?:ся|ась|ись)|отписка|неписать|несвязываться)$/u.test(token)) return { veto:'unsubscribed' };
    if (denialPhrase.test(raw)) review = true;
  }
  return review ? { review } : null;
}

// Boolean results such as "Email Valid" or "Deliverable" contradict a positive status.
// Scope stripping turns "Emailable", "Contactable" and "Email Quality" into "able" and "quality".
const assertion = /^(?:able|quality|valid|validemail|verified|deliverable|emailable|contactable|mailable|sendable|safetosend|reachable)$/;

// CRM scope words around a consent field do not change its meaning.
const scope = /^(?:contact|person|lead|prospect|user|customer|recipient|subscriber|client|crm|primary|work|business|emails?\d*|is|has|have|globally|global|marketing|sales|newsletter|gdpr)+/;
function consentKind(flag, header) {
  if (/отпис|не\s+(?:писать|беспокоить|контактировать|связываться)/i.test(header)) return 'out';
  const core = flag.replace(scope, '');
  // Links appear on every row, and phone or SMS preferences are not email consent.
  if (/(?:url|link|token|page|count|rate)s?$|sms|phone|call|whatsapp/.test(core)) return '';
  if (permissionVeto.test(core) || /^espsuppres(?:sion|sed)$/.test(core)) return 'out';
  if (/^(?:unsubscrib|optedout|optout|donot|dont|noemail|nocontact|notsubscribed|suppres|blacklist|blocklist|denylist|removefrom|stopsending|stopemail)/.test(core)) return 'out';
  if (/^(?:exclud(?:e|ed)from|blockedfrom)(?:all)?(?:marketing)?emails?/.test(core)) return 'out';
  if (/(?:optout|optedout|unsubscribed?|donotcontact|donotemail|donotmail)$/.test(core)) return 'out';
  if (/^(?:date|time|when)(?:unsub|optout|optedout)/.test(core)) return 'out';
  if (/^accepts?(?:email)?marketing(?:emails?)?$/.test(core) || /^(?:newsletters?|marketingemails?|emailmarketing|(?:email|marketing)preferences?)$/.test(header.normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g,''))) return 'in';
  if (/^(?:dnc|dne|unsub)(?:bed|status|flag|list|reason|date|time|at|on)?$/.test(core)) return 'out';
  if (/^(?:can|may|allow|okto)(?:be)?(?:email|mail|contact)(?:ed)?$/.test(core) ||
      (/^(?:permission|allowed)(?:status)?$/.test(core) && /email|marketing|newsletter|contact|gdpr/i.test(header))) return 'in';
  if (/^(?:subscribed|subscription(?:status)?|opt(?:ed)?in|consent(?:ed|given)?)(?:status)?$/.test(core)) return 'in';
  return '';
}

// Unrecognized text in a catch-all column is not evidence of a normal domain.
function catchAllVerdict(value) {
  const text = String(value ?? '').trim();
  const token = flagToken(text);
  if (blank(text) || no.has(token) || positive.has(token) ||
      /^(?:(?:no|not|non)(?:a)?(?:catch|accept)all(?:domain)?|notdetected|undetected)$/.test(token)) return '';
  if (yes.has(token) || catchAllToken(token) || reportsCatchAll(text) ||
      /^(?:yes|true|likely|probabl[ey]|possibl[ey]|detected|confirmed)/.test(token)) return 'yes';
  return 'review';
}

// A provider may append a qualifier to "valid". Only match a complete label.
function reportsCatchAll(value) {
  if (!value) return false;
  const text = String(value).normalize('NFKC').toLowerCase().replace(/[\u200B-\u200D\uFEFF]/gu,'');
  if (!text.includes('catch') && !text.includes('accept')) return false;
  const labels = text.replace(/\b(?:no|not|non)[\s_.-]*(?:a[\s_.-]+)?(?:catch|accepts?)[\s_.=-]*all\b|(?:catch|accepts?)[\s_.=-]*all\s*[:=]\s*(?:false|no|0)\b/g,'');
  return /(?:^|[^a-z0-9])(?:catch|accepts?)[\s_.=-]*all(?:[\s_-]*domain)?(?=$|[^a-z0-9])/.test(labels);
}

// Numbered evidence belongs to a mailbox, never to the entire row.
function mailboxSlot(key) {
  if (/^(secondary|alternate|alternative|other|second|additional|extra|personal|private|backup)email|^email(?:status)?(?:secondary|alternate|other|personal)/.test(key)) return 2;
  return Number(key.match(/email(?:address)?(\d+)/)?.[1] ?? key.match(/(\d+)$/)?.[1] ?? 1);
}

export function safetyColumns(headers) {
  const result = { statuses: [], risks: [], flags: [], consentFlags: [], subscriptions: [], requiredSubscription: new Set(), catchAll: [], mailboxCatchAll: new Set(), review: [], complaints: [],
    leadStatuses: [], labels: [], bounceDates: [], bounceFlags: [], statusChecks: [], assertions: [], vetoAssertions: new Set(), unclassified: [], slots: [], addresses: [], generic: [] };
  headers.forEach((header, i) => {
    const full = normalize(header);
    const source = full.replace(vendors, '');
    result.slots[i] = mailboxSlot(source);
    const key = source.replace(/\d+$/, '').replace(/^(?:secondary|alternate|alternative|other|second|additional|extra|personal|private|backup)(?=email)/,'')
      .replace(/email(?:address|secondary)/,'email').replace(/^emailstatussecondary$/,'emailstatus');
    const flag = key.replace(/^(?:contact|email\d*|person|is)+/, '');
    if (key === 'status' && full === key) result.generic.push(i);
    if (/статус/i.test(header) && !/телефон|звон|заказ|сделк/i.test(header)) {
      result.statusChecks.push(i);
      return;
    }
    if (assertion.test(flag)) {
      result.assertions.push(i);
      // "Verified = false" can mean not checked yet, so it only requires review.
      if (flag !== 'verified') result.vetoAssertions.add(i);
      return;
    }
    if (labelColumn.test(key) || /\b(?:notes?|comments?|remarks?|tags?|labels?)\b/i.test(header) || /(?:notes?|comments?|remarks?|feedback|transcript|replytext|lastreply|tags?|labels?)$/.test(key) ||
        /(?:заметк|комментар|теги|примечани)/i.test(header)) {
      result.labels.push(i);
      return;
    }
    if (/bounce/.test(key) && /date|time|stamp|lastbounced?$|bounced?(?:at|on)$/.test(key)) {
      result.bounceDates.push(i);
      return;
    }
    if (/bounce/.test(key) && !/rate|url/.test(key)) {
      result.bounceFlags.push(i);
      return;
    }
    if (['spamtrap','abuse'].includes(flag) || /^(?:(?:spam|abuse)?complain(?:t|ed)|(?:markedas|reported(?:as)?)spam)(?:at|on|date)?$/.test(flag)) result.complaints.push(i);
    const consent = consentKind(flag, header);
    const knownCatchAll = catchAllToken(flag.replace(/^domain(?:is)?/,'').replace(/(?:email|mailbox|address)$/,'')) || flag === 'allaccepting';
    if (consent === 'in') {
      result.subscriptions.push(i);
      if (/subscribed|subscription|status/.test(key)) result.requiredSubscription.add(i);
    }
    else if (consent === 'out' || /^unsubscribed?reason$/.test(flag) || /^(?:unsubscribed?|optedout|optout)(?:at|date)$/.test(flag) ||
      (negative.has(flag) && consentVeto.test(flag))) result.consentFlags.push(i);
    else if (/^(?:has)?(?:unverified|notverified)(?:email|address)?$/.test(flag)) result.risks.push(i);
    else if (/^not(?:valid|deliverable)(?:email|address)?$/.test(flag)) result.flags.push(i);
    else if (/^(?:is|has|work|primary|contact|email|address|domain|mailbox|delivery|deliverability|verification)*(?:risk|risky)(?:email|level|score|rating|flag|type|address)?$/.test(key)) result.risks.push(i);
    else if (/^(?:is|has|email|address|mailbox)*(?:disposable|spamtrap|rolebased|abuse|invalid)(?:emails?|address|domain|mailbox|flag|detected)$/.test(key)) result.flags.push(i);
    else if (negative.has(key) || negative.has(flag) || /^isrole(?:email|address|mailbox)?$/.test(source)) result.flags.push(i);
    else if (knownCatchAll || /^(?:primary|work|business|email\d*|domain|mx|smtp|server|is|has)*(?:catch|accepts?)all(?:domains?|emails?|mailbox|address)?(?:status|result|check|flag|detected|risk|score|rating|indicator)?$/.test(flag)) {
      result.catchAll.push(i);
      if (!knownCatchAll && source.includes('email')) result.mailboxCatchAll.add(i);
    }
    // Stages and labels are metadata. An explicit status must match the allowlist.
    else if (/^(?:contact|person|lead|prospect)?stage$/.test(key)) {
      result.leadStatuses.push(i);
      result.review.push(i);
    }
    else if (['reviewreason','cyberleadreview','mailboxtype','quarantinereason'].includes(key)) result.review.push(i);
    else if (['emailtype','emailstate','emailverdict','verdict','emailcheck','emailverificationstate','emailvalidatorstatus','emailverifierstatus','emailvalidationresult','emaildeliverabilityresult'].includes(key)) result.statuses.push(i);
    else if (/^(?:(?:work|business|primary|person|contact|personal)?email\d*)?(?:status|substatus|result|validity|verification|validation|deliverability|verificationstatus|validationstatus|verificationresult|validationresult|deliverabilitystatus)$/.test(key) ||
      (full !== key && key === '')) result.statuses.push(i);
    else if (!/^(?:phone|sms|call|whatsapp)/.test(key) &&
        (/(?:status|(?:verification|validation|validity|subscription|deliverability)(?:state|result|outcome|flag|type)?|optinstate|consentstate)$/.test(key) ||
         /\b(?:status|subscription|validation)\b/i.test(header) && !/(?:at|date|on|time|timestamp|url|link)$/.test(key))) {
      result.statusChecks.push(i);
    }
    else if (/^(?:spam|complaint|gdpr|blocked|blacklist|spamreport|invalid|removed|stopped)/.test(flag)) result.flags.push(i);
    else if (!identity.has(key) && !unscanned.test(key)) result.unclassified.push(i);
  });
  return result;
}

// Expansions such as "do_not_mail - role_based" must retain the veto.
const unsafePart = /(?:^|[^a-z0-9])(invalid|undeliverable|hard[\s_-]*bounce[d]?|do[\s_-]*not[\s_-]*(?:mail|contact|email)|spam[\s_-]*trap|abuse|disposable|unsubscribe[d]?|opt(?:ed)?[\s_-]*out|role[\s_-]*based|blocked|suppressed)(?=$|[^a-z0-9])/i;

export function verificationSignals(cells, columns, mapped, strict = false, mapping) {
  const selected = columns?.slots?.[mapping?.email] ?? 1;
  const indices = columns?.statuses ?? [];
  const override = mapping?.verification;
  const extra = mapped && !indices.includes(override) && !columns?.subscriptions?.includes(override) &&
    !columns?.consentFlags?.includes(override) && !columns?.domainStatus?.has(override);
  let blocked = '', verified = false, catchAll = false, review = '', optedOut = false;
  let otherVerified = false;
  let complaint = false;
  function labelVeto(value) {
    const evidence = riskLabels(value);
    if (evidence.complaint) complaint = true;
    if (consentVeto.test(evidence.veto)) optedOut = true;
    return evidence.veto;
  }
  function applyVeto(veto) {
    if (!veto) return;
    blocked = veto;
    if (consentVeto.test(veto)) optedOut = true;
    if (['spamtrap','abuse','spamcomplaint','complained'].includes(veto)) complaint = true;
  }
  for (let k=0; k<indices.length + (extra ? 1 : 0); k++) {
    const index = indices[k] ?? override;
    const value = statusText(k < indices.length ? cells[index] : mapped);
    if (!value) {
      // A spare mailbox's missing result must not veto an explicitly verified primary.
      if ((columns?.slots?.[index] ?? 1) === selected) review = 'Missing verification status';
      continue;
    }
    if (positive.has(value)) {
      const ambiguous = columns?.leadStatuses?.includes(index) || columns?.statusChecks?.includes(index) ||
        columns?.labels?.includes(index) || (columns?.generic?.includes(index) && indices.length > 1);
      const other = mapping && columns?.addresses?.some(i => i !== mapping?.email &&
        columns.slots[i] === selected && cells[i]?.trim() && cells[i].trim().toLowerCase() !== cells[mapping.email]?.trim().toLowerCase());
      if (ambiguous || other || (columns?.slots?.[index] ?? 1) !== selected) otherVerified = true;
      else verified = true;
      continue;
    }
    if (reportsCatchAll(value)) catchAll = true;
    const veto = labelVeto(value);
    if (veto) applyVeto(veto);
    else if (value === 'excluded') applyVeto('suppression');
    else if (!catchAll) review = 'Risky or unconfirmed email status';
  }
  for (const i of columns?.statusChecks ?? []) {
    if (columns.domainStatus?.has(i)) continue;
    const text = statusText(cells[i]);
    if (reportsCatchAll(text)) catchAll = true;
    const veto = labelVeto(text);
    if (veto) applyVeto(veto);
    else if (!permittedStatus.has(text)) review = 'Unrecognized source status';
  }
  for (const i of columns?.bounceFlags ?? []) {
    const value = statusText(cells[i]);
    if (no.has(value) || /^(?:no bounce|not bounced|clear|ok|valid)$/.test(value)) continue;
    if (yes.has(value) || labelVeto(value) || Number(value)>0 || /^(?:hard|soft)$/.test(value)) applyVeto('bounced');
    else review = 'Unconfirmed bounce status';
  }
  // Consent is a separate signal. A subscription cannot verify a mailbox.
  for (const i of columns?.consentFlags ?? []) {
    const text = String(cells[i] ?? '').trim();
    const token = flagToken(text);
    if (blank(text) || no.has(token) || denied(text) || consentClear.has(token)) continue;
    // Reason text can be in any language, even when its ASCII token is empty.
    if (['active','pending','unknown'].includes(token)) review = 'Unconfirmed email subscription status';
    else optedOut = true;
  }
  for (const i of columns?.subscriptions ?? []) {
    const value = cells[i] ?? '';
    const token = flagToken(value);
    // Permission booleans are distinct from enumerated subscription statuses.
    if (permittedStatus.has(statusText(value)) || (!columns.requiredSubscription?.has(i) &&
        (subscriptionOK.has(token) || denied(value.trim())))) continue;
    if (blank(value.trim()) && !columns.requiredSubscription?.has(i)) continue;
    if (negative.has(token) || subscriptionOff.has(token) || labelVeto(value)) optedOut = true;
    else review = 'Unconfirmed email subscription status';
  }
  for (const i of columns?.complaints ?? []) {
    const value = statusText(cells[i]);
    if (!blank(value) && !no.has(flagToken(value))) applyVeto('spamcomplaint');
  }
  for (const i of columns?.flags ?? []) {
    const value = statusText(cells[i]);
    if (!blank(value) && !no.has(flagToken(value))) applyVeto('blocked');
  }
  for (const i of columns?.assertions ?? []) {
    const text = statusText(cells[i]);
    // Some tools put the mailbox in "Valid Email". A different address or a
    // comment containing @ does not establish anything about the selected one.
    if (text.includes('@') && text === statusText(cells[mapping?.email])) continue;
    if (blank(text)) {
      if (columns.slots[i] === selected) review = 'Missing verification status';
      continue;
    }
    const token = flagToken(text);
    if (yes.has(token) || positive.has(text) || ['good','high','excellent'].includes(text)) continue;
    const veto = labelVeto(text);
    if (veto) applyVeto(veto);
    else if (no.has(token) && columns.vetoAssertions.has(i)) applyVeto('invalid');
    else review = 'Risky or unconfirmed email status';
  }
  for (const i of columns?.risks ?? []) {
    const value = statusText(cells[i]);
    if (no.has(value) || /^(?:low|safe|no risk|not risky|0(?:\.0+)?%?)$/.test(value)) continue;
    const veto = labelVeto(value);
    if (veto) applyVeto(veto);
    else if (reportsCatchAll(value)) catchAll = true;
    else review = 'Unconfirmed email risk';
  }
  // Labels cannot prove delivery. Explicit risks still apply alongside a
  // verified mailbox, even when the column has no visible field mapping.
  function inspectLabel(text) {
    if (!text) return;
    if (reportsCatchAll(text)) catchAll = true;
    const risk = /\b(?:risky|high[\s_-]*risk|unverified|unverifiable)\b/i;
    if (risk.test(text) && text.split(/[;,|/\r\n]+/).some(label =>
      risk.test(label) && !/^\s*not[\s_-]+risky\s*$/i.test(label))) review = 'Source reports mailbox risk';
    if (/\b(?:not[\s_-]*subscribed|consent[\s_-]*(?:withdrawn|revoked)|dne)\b/i.test(text)) optedOut = true;
  }
  for (const i of columns?.unclassified ?? []) {
    inspectLabel(cells[i]);
    const found = strayDenial(cells[i]);
    if (found?.veto) applyVeto(found.veto);
    else if (found) review = 'Possible opt-out in an unmapped column';
  }
  for (const i of columns?.labels ?? []) {
    inspectLabel(cells[i]);
    applyVeto(labelVeto(cells[i]));
  }
  function readCatchAll(value) {
    const verdict = catchAllVerdict(value);
    if (verdict === 'yes') catchAll = true;
    else if (verdict) review = 'Unconfirmed catch-all status';
  }
  for (const i of columns?.catchAll ?? []) {
    if (columns.mailboxCatchAll?.has(i) && columns.slots[i] !== selected) continue;
    readCatchAll(cells[i]);
  }
  if (mapping?.catchAll >= 0 && !columns?.catchAll?.includes(mapping.catchAll)) readCatchAll(cells[mapping.catchAll]);
  for (const i of columns?.domainStatus ?? []) {
    const value = statusText(cells[i]);
    const veto = labelVeto(value);
    if (veto) applyVeto(veto);
    else if (reportsCatchAll(value)) catchAll = true;
    else if (!permittedStatus.has(value)) {
      review = 'Unconfirmed domain status';
    }
  }
  for (const i of columns?.review ?? []) {
    const text = String(cells[i] ?? '').trim();
    if (!text || denied(text) || /^(?:ready|safe|valid|normal|personal|false|no|0)$/i.test(text)) continue;
    inspectLabel(text);
    const token = normalize(text);
    const veto = labelVeto(text);
    if (consentVeto.test(veto) || withdrawn.has(token)) optedOut = true;
    if (['spamtrap','abuse','spamcomplaint'].includes(veto)) complaint = true;
    if (veto || token === 'excluded') blocked = 'suppression';
    else if (columns?.leadStatuses?.includes(i)) continue;
    else review = 'Unresolved review or quarantine on reimport';
  }
  if (optedOut && !blocked) blocked = 'unsubscribed';
  if (!verified && otherVerified && !review) review = 'Verification does not identify the selected email';
  if ((strict || indices.length) && !verified && !review && !catchAll) review = 'Missing or unrecognized verification status';
  return { blocked, verified, catchAll, review, complaint, optedOut };
}

// Reject impossible calendar dates even when Date.parse rolls into the next month.
function verificationAge(value, now) {
  const text = value?.trim();
  if (!text) return 'absent';
  // Date-only evidence uses UTC consistently in the browser and in workers.
  let stamp = Date.parse(text);
  if (!Number.isFinite(stamp)) return 'invalid';
  const iso = /^(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?=$|[T\s])/i.exec(text);
  const us = !iso && /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?=$|\s)/.exec(text);
  if (!iso && !us) return 'invalid';
  const [,year,month,day] = iso || ['',us[3],us[1],us[2]];
  if (+month < 1 || +month > 12 || +day < 1 || +day > new Date(Date.UTC(+year,+month,0)).getUTCDate()) return 'invalid';
  if (!/[T\s]/i.test(text)) stamp = Date.UTC(+year,+month-1,+day);
  if (stamp > now) return 'invalid';
  return now - stamp > rules.staleDays * 86400000 ? 'stale' : 'current';
}

export function assessContact(raw, email, mx, now, signals = verificationSignals([], null, raw.verification), cells, mapping) {
  const role = roles.has(email.split('@')[0].split('+')[0].replace(/[._-]/g, ''));
  const catchAll = signals.catchAll || catchAllVerdict(raw.catchAll) === 'yes' || reportsCatchAll(raw.domainStatus);
  const age = verificationAge(raw.verifiedAt, now);
  let stale = age === 'stale', invalidDate = age === 'invalid';
  for (const i of mapping?.safety?.verifiedAt ?? []) {
    if (i === mapping.verifiedAt) continue;
    const other = verificationAge(cells[i], now);
    if (other === 'stale') stale = true;
    if (other === 'invalid') invalidDate = true;
  }
  let bounceDate = false;
  for (const i of mapping?.safety?.bounceDates ?? []) {
    const age = verificationAge(cells[i], now);
    if (age === 'absent') continue;
    bounceDate = true;
    if (age === 'invalid') invalidDate = true;
    if (age === 'stale') stale = true;
  }
  const verified = !bounceDate && signals.verified && !signals.blocked && !signals.review && !catchAll && !invalidDate && !stale;
  const knownBad = Boolean(signals.blocked);
  const domainSignal = [raw.domainStatus, raw.verification].join(' ');
  const parked = /\b(?:parked|domain for sale|parking page)\b/i.test(domainSignal) && !/\bnot parked\b/i.test(domainSignal);
  const dead = /\b(?:nxdomain|dead|expired domain|domain expired|null mx|domain not found|nonexistent)\b/i.test(domainSignal) ||
    /^(?:expired|inactive|offline permanently|closed)$/i.test(raw.domainStatus);
  const catchScore = catchAll ? Math.min(100, 50 + 20 * Number(role) + 15 * Number(stale) +
    15 * Number(mx?.status !== 'found') + 10 * Number(!raw.linkedin)) : null;
  return { role, catchAll, catchScore, quarantine: role || catchAll || bounceDate || invalidDate || stale, bounceDate, verified, knownBad, parked, dead, stale, invalidDate };
}

export function flightScore(selected, total) {
  if (!Number.isSafeInteger(total) || !Number.isSafeInteger(selected) || total < 1 || selected < 1 || selected > total) return 0;
  return selected === total ? 100 : Math.min(99, Math.round(100 * selected / total));
}

// A blocked domain covers its subdomains, never its parent or a lookalike.
export function suppressedHost(host, domains) {
  for (let name = host ?? ''; name.includes('.'); name = name.slice(name.indexOf('.') + 1)) {
    if (domains.has(name)) return true;
  }
  return false;
}

export function matchesSuppression(row, stop) {
  return stop.emails.has(row.data.email) ||
    [row.emailDomain, row.websiteDomain, row.sourceWebsite, ...(row.sourceDomains ?? []), ...(row.alternateDomains ?? [])]
      .some(host => suppressedHost(host, stop.domains)) ||
    Boolean(row.alternateEmails?.some(email => stop.emails.has(email)));
}

// Manual Review and domain-only Clay rows also need a last check against
// opt-outs. A different export type must never undo a source veto.
export function blockedForExport(row, stop) {
  if (row.consentBlocked || row.knownBad || row.signals?.blocked || row.code === 'suppression' || row.code === 'duplicate') return true;
  return Boolean(stop && matchesSuppression(row, stop));
}

// Recheck the original safety decision, fresh verification fields and active
// suppression lists at the platform boundary. A changed status alone never clears a hold.
function safeCampaignRow(row) {
  if (row.previousCatchAll && (!row.catchAllConfirmed || !row.verified)) return false;
  if (row.auditedStatus !== 'Ready' || row.status !== 'Ready' || row.code || row.reasons?.length || row.quarantine ||
      row.knownBad || row.hardFailure || row.dead || row.parked || row.stale || row.invalidDate || row.role ||
      row.catchAll || row.signals?.catchAll || row.signals?.optedOut || row.signals?.complaint || row.signals?.blocked || row.signals?.review || !row.emailDomain ||
      !row.raw || typeof row.raw.email !== 'string' || row.raw.email.toLowerCase() !== row.data?.email ||
      (row.mx && !validMX(row.mx)) || (row.requireMX && (!row.mx || row.mx.imported))) return false;
  if (row.strictVerification && !row.verified) return false;
  return !blockedForExport(row);
}

export function preExportGuard(row, stop) {
  if (!safeCampaignRow(row)) return false;
  for (const value of [row.raw.verification, row.data.verification]) {
    const current = verificationSignals([], null, value);
    if (current.blocked || current.review || current.catchAll) return false;
  }
  if (row.raw.catchAll !== row.data.catchAll || catchAllVerdict(row.raw.catchAll)) return false;
  return !stop || !matchesSuppression(row,stop);
}

export function validFallback(value) {
  return Boolean(value?.trim()) && !/^(?:n\/?a|unknown|none|null|undefined|[-–—]+)$/i.test(value.trim()) &&
    !/[{}<>]/.test(value);
}

export function renderVariables(template, lookup) {
  return template.replace(/\{\{\s*([\p{L}\p{N}_. -]+?)(?:\s*\|\s*([^{}|]*))?\s*\}\}/gu, (token, key, fallback) => {
    if (fallback !== undefined && !validFallback(fallback)) return token;
    const value = lookup(key.trim());
    return validFallback(value) ? value.trim() : fallback?.trim() || token;
  });
}

// All risk weights are scenario assumptions, never an SMTP result.
export function bounceWeight(row, catchRate = risk.catchAll) {
  if (row.hardFailure) return risk.dead;
  if (row.code === 'guard' || row.parked) return risk.typo;
  if (row.catchAll) return catchRate;
  if (row.role) return risk.role;
  if (row.stale) return risk.stale;
  return row.verified ? risk.verified : risk.unchecked;
}
export function breakdown(rows) {
  const groups = Object.fromEntries(rules.providerNames.map(name => [name, 0]));
  for (const row of rows) {
    const provider = row.mx?.provider;
    groups[Object.hasOwn(groups, provider) ? provider : 'Unchecked']++;
  }
  return groups;
}
const mean = (sum, n) => n ? sum / n : 0;
const bounded = value => Math.max(0, Math.min(100, value));
const reputation = rate => bounded(100 - rate * 4);
export function impact(rows, perRow, unit, catchRate = risk.catchAll) {
  let raw = 0, clean = 0, ready = 0, hard = 0, excluded = 0, quarantined = 0;
  for (const row of rows) {
    const weight = bounceWeight(row, catchRate);
    raw += weight;
    if (row.status === 'Ready') { ready++; clean += weight; }
    if (row.status === 'Excluded') {
      excluded++;
      if (row.hardFailure) hard++;
    }
    if (row.status === 'Manual Review' && row.quarantine) quarantined++;
  }
  const before = mean(raw, rows.length), after = mean(clean, ready);
  const credits = excluded * perRow;
  return {
    hard, excluded, ready, quarantined, before, after, credits, dollars: credits * unit,
    reduction: before && ready ? (before - after) / before * 100 : null,
    reputationDelta: ready ? reputation(after) - reputation(before) : null,
  };
}

export function bounceHold(observed) {
  return observed !== null && (!Number.isFinite(observed) || observed < 0 || observed >= rules.bounceLimit);
}

// Local, pre-send heuristic. Unknown DNS is not evidence of a missing record.
export function threatLevel(rows, dns, observed, catchRate = risk.catchAll) {
  let flagged = 0, weight = 0;
  for (const row of rows) {
    if (row.signals?.complaint || ['spamtrap','abuse','spamcomplaint'].includes(row.signals?.blocked)) flagged++;
    weight += bounceWeight(row, catchRate);
  }
  const share = mean(100 * flagged, rows.length);
  const modeled = mean(weight, rows.length);
  const measured = Number.isFinite(observed) && observed >= 0 && observed <= 100 ? observed : null;
  const rate = Math.max(modeled, measured ?? 0);
  const missing = ['spf','dmarc'].filter(key => dns?.[key]?.status === 'missing');
  const known = rows.length || measured !== null || ['spf','dmarc'].some(key =>
    ['ok','missing','warning'].includes(dns?.[key]?.status));
  const severity = Math.max(rate >= 5 ? 3 : rate >= rules.bounceLimit ? 2 : rate >= 1 ? 1 : 0,
    share >= 1 ? 3 : share >= 0.1 ? 2 : flagged ? 1 : 0);
  const level = known ? ['Low','Moderate','High','Critical'][Math.min(3, severity + missing.length)] : null;
  const details = [];
  if (rows.length) details.push('Spamtrap / abuse ' + flagged + '/' + rows.length, 'Raw bounce estimate ' + modeled.toFixed(2) + '%');
  if (measured !== null) details.push('Observed ' + measured + '%');
  for (const key of ['spf','dmarc']) details.push(key.toUpperCase() + ' ' + (dns?.[key]?.status || 'unchecked'));
  return { level, flagged, share, modeled, measured, missing, detail: details.join(' · ') };
}

// First touches only. A cumulative rate avoids resetting the risk at midnight.
// The counterfactual isolates the day catch-alls change the threshold decision.
export function simulate(rows, cleaned, {rawDaily, cleanDaily, catchRate = risk.catchAll}) {
  if (!Number.isSafeInteger(rawDaily) || rawDaily <= 0 || !Number.isSafeInteger(cleanDaily) || cleanDaily < 0 ||
      !Number.isFinite(catchRate) || catchRate < 0 || catchRate > 100) throw Error('Check the simulation inputs.');
  function project(list, capacity) {
    let count = 0, total = 0, withoutCatch = 0, firstHold = null, catchDay = null;
    const days = Array.from({ length: 7 }, (_, i) => {
      const start = count;
      for (const row of list.slice(start, start + capacity)) {
        const weight = bounceWeight(row, catchRate);
        total += weight;
        withoutCatch += row.catchAll ? risk.unchecked : weight;
        count++;
      }
      const rate = mean(total, count);
      // Decimal risk weights can add up to 1.9999999999999998 at the 2% boundary.
      const hold = Number(rate.toFixed(10)) >= rules.bounceLimit;
      if (hold && !firstHold) firstHold = i + 1;
      if (hold && !catchDay && Number(mean(withoutCatch,count).toFixed(10)) < rules.bounceLimit) catchDay = i + 1;
      const rep = reputation(rate);
      return { day: i + 1, sends: count - start, rate, hold, reputation: count ? rep : null,
        inbox: count ? bounded(98 - rate * 2 - (hold ? 15 : 0)) : null };
    });
    return { days, firstHold, catchDay };
  }
  return { raw: project(rows, rawDaily), clean: project(cleaned, cleanDaily) };
}
