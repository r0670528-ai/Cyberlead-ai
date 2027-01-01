import { baseKeys, platformHeaders, buildExport, checkedCSV, detectSchema, companyOnlyRows } from './platformAdapter.js';
import { assessContact, personalProfile, cleanText, importedMX, validMX, validFallback, safetyColumns, verificationSignals, matchesSuppression, rules as policy } from './complianceShield.js';
import { analyzeCopy, copyIssues } from './spamShield.js';
export { detectSchema, baseKeys, platformHeaders, buildExport, checkedCSV };
import { CSV } from './csv.js';
export { dns, mxResult, auditDomain } from './dns.js';
export { CSV, copyIssues, matchesSuppression };

// Keep the raw address only in the current input. The browser persists just
// 128 bits of SHA-256 per normalized mailbox, never a row or an approval.
export async function mailboxHashes(records, column, active = () => true) {
  const hashes = new Map();
  if (column < 0) return hashes;
  const encoder = new TextEncoder();
  const emails = [...new Set(records.map(row => (row[column] || '').trim().toLowerCase()).filter(Boolean))];
  for (let i = 0; i < emails.length && active(); i += 256) {
    await Promise.all(emails.slice(i, i + 256).map(async email => {
      const digest = await crypto.subtle.digest('SHA-256', encoder.encode(email));
      hashes.set(email, Array.from(new Uint8Array(digest, 0, 16), b => b.toString(16).padStart(2, '0')).join(''));
    }));
  }
  return hashes;
}

const Audit = (() => {
  const fields = [
    { key: 'email', label: 'Email', aliases: 'email|work email|founder email|business email|email address|primary email|verified email|corporate email|person email|contact email|professional email|email 1|work email 1|email 1 address|emails|prospect email|email work|email primary|found work email|find work email|business email 1|lead email|contact work email|email address 1' },
    { key: 'first', label: 'First Name', aliases: 'first name|given name|contact first name|person first name|fname|prospect first name|lead first name|first' },
    { key: 'last', label: 'Last Name', aliases: 'last name|surname|family name|contact last name|person last name|lname|prospect last name|lead last name|last' },
    { key: 'company', label: 'Company Name', aliases: 'company name|company name for emails|company|account name|organization name|organization|employer|company legal name|current company|current company name|clean company name|account|prospect company|company for emails|company name current' },
    { key: 'website', label: 'Website / Domain', aliases: 'company domain|domain|corporate website|company website|website|website url|company website url|company url|organization website|website / domain|organization domain' },
    { key: 'linkedin', label: 'LinkedIn URL', aliases: 'person linkedin url|linkedin url|linkedin|linkedin profile url|contact linkedin url|person linkedin|linkedin profile|lead linkedin url|sales navigator url|profile url|sales nav url|sales profile url|profile link|profile link sn|contact linkedin|public profile url|lead profile url|linkedin profile link|linkedin link' },
    { key: 'opener', label: 'Opener / Personalization', aliases: 'opener|icebreaker|personalization|personalisation|first line|opening line|personalized opener|custom icebreaker|ice breaker|ai personalization|ai opener|ai icebreaker|custom opener|personalized first line|custom first line' },
    { key: 'source', label: 'Source URL', aliases: 'source url|opener source url|evidence url|personalization source|source link' },
    { key: 'title', label: 'Job Title', aliases: 'job title|title|position|role|person title|headline|current position|current job title|job position|position title' },
    { key: 'verification', label: 'Email Verification Status', aliases: 'verification|email verification status|email status|verification status|deliverability status|email verification|email deliverability|email result|email verification result|email validation|email validation status|email status 1|email type|email 1 status|status|email validity' },
    { key: 'id', label: 'Contact ID', aliases: 'cyberlead contact id|contact id|lead id|external record id|person id|apollo contact id' },
    { key: 'catchAll', label: 'Catch-All', aliases: 'catch all|is catch all|accept all|is accept all|catchall|email catch all|email is catch all|email domain catch all|domain catch all|catch all status|catch all email|email catch all status|primary email catch all status|domain catch all status|accepts all' },
    { key: 'domainStatus', label: 'Domain Status', aliases: 'domain status|email domain status|website status|domain health|domain state|domain type|website state' },
    { key: 'verifiedAt', label: 'Last Verified', aliases: 'verification date|verified date|last verified date|email verification date|verification timestamp|last verified|email last verified|email last verified at|last verified at|verified at|email verified at|last verification date|email last verified date|verified on|email verified on|last verified on|validation date|email validation date|email validated at|last validated at|verification time|email verification timestamp|verified timestamp|last verification time|validated on' },
    { key: 'mxHost', label: 'MX Host', aliases: 'mx host|mx exchange|mx records|mx record|mx server|mx' },
  ];
  const neutralOpener = 'I wanted to introduce myself and see if a quick conversation would be useful.';
  const free = new Set('gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.fr yahoo.de yahoo.co.jp ymail.com rocketmail.com hotmail.com hotmail.co.uk hotmail.fr outlook.com live.com msn.com aol.com icloud.com me.com mac.com mail.ru inbox.ru list.ru bk.ru yandex.ru yandex.com ya.ru proton.me protonmail.com pm.me gmx.com gmx.de mail.com zoho.com'.split(' '));
  const disposable = new Set(policy.blockedDomains);
  const typo = /(?:^|\.)(?:gmial|gmai|gmal|yaho|outlok|hotmial)\.[a-z.]+$|\.con$/i;
  const keyOf = (value) => value.normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g, '');
  const addressHeader = /^(?:work|business|primary|secondary|second|alternate|alternative|other|additional|extra|personal|private|backup)?emails?(?:address(?:es)?)?\d*(?:address|secondary|alternate|personal|other)?$/;
  const guardedDomain = (host) => typo.test(host) || host.split('.').some((_, index, parts) => disposable.has(parts.slice(index).join('.')));

  function detect(headers) {
    const keys = headers.map(keyOf);
    const mapping = Object.fromEntries(fields.map(({ key, aliases }) => [
      key, aliases.split('|').map((alias) => keys.indexOf(keyOf(alias))).find((index) => index >= 0) ?? -1,
    ]));
    if (mapping.opener < 0) mapping.opener = keys.findIndex(name =>
      /icebreaker|opener|personaliz|personalis/.test(name) && !/source|status|score|url/.test(name));
    if (mapping.opener < 0) mapping.opener = keys.findIndex(name => ['snippet1','custommessage'].includes(name));
    mapping.safety = safetyColumns(headers);
    // Keep source evidence separate from the column currently shown or exported.
    for (const {key,aliases} of fields) {
      if (!['website','email','id','linkedin','verifiedAt','domainStatus','mxHost'].includes(key)) continue;
      const names = new Set(aliases.split('|').map(keyOf));
      const indices = new Set();
      keys.forEach((name,i) => {
        if (names.has(name) || names.has(name.replace(/\d+$/,'')) || (key === 'email' && addressHeader.test(name)) ||
            (key === 'verifiedAt' && /(?:verifi(?:ed|cation)|validat(?:ed|ion))(?:date|time|timestamp|on|at)\d*$|^(?:email)?(?:last(?:email)?checked(?:at|on|date)?|checked(?:at|on|date))$|^(?:date|last)(?:email)?(?:verified|validated|checked)$/.test(name))) indices.add(i);
      });
      if (key === 'email') mapping.safety.addresses = [...indices];
      else mapping.safety[key === 'website' ? 'websites' : key] = indices;
    }
    if (mapping.verification < 0) mapping.verification = mapping.safety.statuses[0] ?? -1;
    return mapping;
  }

  function setMapping(mapping, key, index) {
    mapping[key] = index;
    if (index < 0) return;
    if (key === 'website') mapping.safety.websites.add(index);
    if (key === 'email' && !mapping.safety.addresses.includes(index)) mapping.safety.addresses.push(index);
    if (key === 'catchAll' && !mapping.safety.catchAll.includes(index)) mapping.safety.catchAll.push(index);
    // Keep an extra manual verdict as a veto, never turn descriptive fields into verification proof.
    if (key === 'verification' && !mapping.safety.statuses.includes(index) &&
        !mapping.safety.subscriptions.includes(index) && !mapping.safety.consentFlags.includes(index) &&
        !mapping.safety.domainStatus.has(index)) mapping.safety.statuses.push(index);
    if (['id','linkedin','verifiedAt','domainStatus','mxHost'].includes(key)) mapping.safety[key].add(index);
  }

  function domain(value) {
    if (typeof value !== 'string' || !value || /[\s\\\p{Cc}]/u.test(value) ||
        /^https?:(?!\/\/[^/])/i.test(value) || /^\/(?!\/[^/])/.test(value)) return '';
    try {
      const url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(value) && !/^[^/:]+:\d/.test(value) ? value : 'https://' + value.replace(/^\/\//, ''));
      const host = url.hostname.replace(/^www\./, '').replace(/\.$/, '');
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return '';
      return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(host) && host.length <= 253 ? host : '';
    } catch {
      return '';
    }
  }

  function validEmail(value) {
    const [local, host, extra] = value.split('@');
    return value.length <= 254 && extra === undefined && host && domain(host) === host.replace(/^www\./, '') &&
      local.length <= 64 && /^[a-z0-9!#$%&'*+/=?^_\x60{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_\x60{|}~-]+)*$/i.test(local);
  }

  // A CRM may store a list or "Display Name <address>" in one cell.
  // Never infer a verified mailbox from such a cell, only collect vetoes.
  function mailboxList(cell) {
    return cell.toLowerCase().split(/[\s,;|<>"()[\]]+/).filter(validEmail);
  }

  function cleanCompany(value) {
    const trimEnd = (name) => name.replace(/[\s.,;:!?\-–—]+$/g, '');
    let name = trimEnd(cleanText(value));
    const suffix = /(?:^|[\s,]+)(?:LLC|INC|LTD|GMBH|CORP|CO|LP|PLC)$/i;
    while (suffix.test(name)) name = trimEnd(name.replace(suffix, ''));
    return name;
  }

  function cleanFirst(value) {
    value = cleanText(value);
    if (value !== value.toUpperCase() && value !== value.toLowerCase()) return value;
    return value.toLowerCase().replace(/(^|[\s.'’\u2010\u2011\-])\p{L}/gu, (letter) => letter.toUpperCase());
  }

  function evidenceIssues(data, report) {
    if (!data.opener || data.opener === neutralOpener) return [];
    const issues = [...report.issues];
    if (report.cliches) issues.push('AI cliché');
    if (report.words > policy.maxWords) issues.push('Opener reaches ' + (policy.maxWords + 1) + ' words');
    if (!data.source) issues.push('Missing source_url');
    else if (!/^https?:\/\//i.test(data.source) || !domain(data.source)) issues.push('Invalid source_url');
    return issues;
  }

  function titlePriority(title) {
    const priority = [/\b(?:founder|co-founder)\b/i, /\b(?:ceo|chief executive officer)\b/i, /\bowner\b/i,
      /\b(?:[es]?vp|vice president)\b/i, /\bhead\b/i].findIndex((pattern) => pattern.test(title));
    return priority < 0 ? 5 : priority;
  }

  function suppression(values) {
    const emails = new Set();
    const domains = new Set();
    for (const value of values) {
      const token = value.trim().toLowerCase().replace(/^@/, '');
      if (validEmail(token)) emails.add(token);
      else {
        const host = domain(token);
        if (host) domains.add(host);
      }
    }
    return { emails, domains };
  }

  // Both APIs use exactly the same whole-file sets and ordering. Yielding between
  // batches lets the browser paint without treating each batch as a separate CSV.
  function run(...args) {
    const audit = auditSteps(...args);
    let step;
    do { step = audit.next(); } while (!step.done);
    return step.value;
  }

  function* auditSteps(records, mapping, rules, stop) {
    const now = rules.now ?? Date.now();
    const strictVerification = rules.strictVerification ?? rules.strict ?? false;
    function inspect(cells, index) {
      const raw = Object.fromEntries(fields.map(({ key }) => [key, (cells[mapping[key]] ?? '').trim()]));
      const email = raw.email.toLowerCase();
      const emailDomain = validEmail(email) ? email.split('@')[1] : '';
      const parsedWebsite = domain(raw.website);
      const websiteDomain = guardedDomain(parsedWebsite) ? '' : parsedWebsite;
      const normalizedCompany = cleanCompany(raw.company);
      const company = rules.cleanCompany === false ? cleanText(raw.company) : normalizedCompany;
      const profile = personalProfile(raw.linkedin);
      const data = {
        ...raw, email, id: raw.id || (rules.contactPrefix ? rules.contactPrefix + '-' + (index + 1) : ''),
        first: rules.cleanFirst === false ? cleanText(raw.first) : cleanFirst(raw.first),
        last: rules.cleanFirst === false ? cleanText(raw.last) : cleanFirst(raw.last), company,
        website: rules.normalize && websiteDomain ? websiteDomain : raw.website, linkedin: profile ? raw.linkedin : '',
      };
      const companyValid = /\p{L}/u.test(normalizedCompany) && !/^(unknown|none|null|n\/a|private|stealth|company name|company_name)$/i.test(normalizedCompany) && !/{{|}}|https?:\/\/|@/i.test(normalizedCompany);
      let imported = importedMX(raw.mxHost);
      // A remap cannot hide a prior null MX, missing MX or malformed host.
      for (const i of mapping.safety?.mxHost ?? []) {
        if (i === mapping.mxHost || !cells[i] || ['null','nxdomain'].includes(imported?.status)) continue;
        const evidence = importedMX(cells[i].trim());
        if (evidence && evidence.status !== 'found') imported = evidence;
      }
      const mx = ['null','nxdomain'].includes(imported?.status) ? imported : rules.mx?.get(emailDomain) ?? imported;
      const signals = verificationSignals(cells, mapping.safety, raw.verification, strictVerification, mapping);
      // Remember all source websites even when the displayed mapping is cleared.
      let sourceDomains;
      for (const i of mapping.safety?.websites ?? []) {
        if (i === mapping.website || !cells[i]) continue;
        const host = domain(cells[i].trim());
        if (host) (sourceDomains ??= []).push(host);
      }
      // An alternate mailbox can match the blocklist. Free and disposable
      // providers identify no company, so only the exact address counts there.
      let alternateEmails, alternateDomains;
      for (const i of mapping.safety?.addresses ?? []) {
        if (i === mapping.email || !cells[i]) continue;
        for (const value of mailboxList(cells[i])) {
          (alternateEmails ??= []).push(value);
          const host = value.split('@')[1];
          if (!free.has(host) && !guardedDomain(host)) (alternateDomains ??= []).push(host);
        }
      }
      const row = {
        index, raw, data, profile, emailDomain, websiteDomain, companyValid, normalizedCompany,
        sourceDomains, sourceWebsite: parsedWebsite, alternateEmails, alternateDomains,
        status: 'Ready', reasons: [], code: '', cleanedCompany: company !== raw.company, mx,
        signals, strictVerification, requireMX: Boolean(rules.mxApplied),
        ...assessContact(raw, email, mx, now, signals, cells, mapping) };
      row.hardFailure = Boolean(email && (!emailDomain || ['invalid','undeliverable','hardbounce','hardbounced','bounced','mailboxnotfound'].includes(signals.blocked) || row.dead || ['null','nxdomain'].includes(mx?.status)));
      const exclude = (code, reason) => Object.assign(row, { status: 'Excluded', code, reasons: [reason] });
      if (matchesSuppression(row, stop)) {
        if (emailDomain && !stop.emails.has(email) && guardedDomain(emailDomain)) return exclude('guard', 'Deliverability Typo Guard: disposable provider');
        return exclude('suppression', 'Matched the suppression list');
      }
      if (rules.excluded?.has(index)) return exclude('user', 'Excluded during guided review');
      if (row.knownBad) return row.hardFailure ? exclude('invalid', 'Source reports an invalid or bounced mailbox') :
        exclude('suppression', 'Source opt-out or blocked verification status');
      if (row.dead || row.parked) return exclude('ghost', row.parked ? 'Source reports parked domain' : 'Source reports dead domain');
      if (emailDomain && guardedDomain(emailDomain)) {
        return exclude('guard', 'Deliverability Typo Guard: disposable provider or likely domain typo');
      }
      if (!emailDomain && (email || !websiteDomain || !companyValid)) return exclude('syntax', email ? 'Invalid email syntax' : 'Email is missing or unmapped');
      if (!emailDomain) row.reasons.push('Email is missing or unmapped');
      if (free.has(emailDomain)) return exclude('free', 'Free email provider');
      if (mx?.status === 'null') return exclude('mx', 'Null MX: domain does not accept email');
      if (mx?.status === 'nxdomain') return exclude('mx', 'Email domain does not exist');

      const hash = rules.mailboxHashes?.get(email);
      if (email && rules.exportedCatchAllHashes?.size && (!hash || rules.exportedCatchAllHashes.has(hash))) {
        row.previousCatchAll = true;
        row.catchAllConfirmed = Boolean(hash && row.verified && rules.confirmedCatchAll?.has(hash));
        if (!row.catchAllConfirmed) row.reasons.push('Previously exported Catch-All · manual confirmation required');
      }
      if (raw.website && !parsedWebsite) row.reasons.push('Invalid company website');
      if (row.role) row.reasons.push('Role-based mailbox');
      if (signals.review) row.reasons.push(signals.review);
      if (row.catchAll) row.reasons.push('Reported catch-all domain');
      if (row.bounceDate) row.reasons.push('Bounce date requires manual review');
      if (row.invalidDate) row.reasons.push(row.bounceDate ? 'Invalid or future bounce date' : 'Invalid verification date');
      if (row.stale) row.reasons.push((row.bounceDate ? 'Bounce record older than ' : 'Verification older than ') + policy.staleDays + ' days');
      if (Object.entries(data).some(([key, value]) => ['first','last','company','title','website'].includes(key) &&
          (/[{}]/.test(value) || (value && !validFallback(value))))) row.reasons.push('Invalid fallback or unresolved field');
      const namePattern = /^\p{L}[\p{L}\p{M}]*(?:[\s.'’\u2010\u2011\-]+\p{L}[\p{L}\p{M}]*)*\.?$/u;
      if (!namePattern.test(data.first) || /^(unknown|none|null|first name|test)$/i.test(data.first)) row.reasons.push('First name needs verification');
      if (!companyValid) row.reasons.push('Company name needs verification');
      if (parsedWebsite && !websiteDomain) row.reasons.push('Deliverability Typo Guard: company domain needs verification');
      if (rules.requireWebsite && !websiteDomain) row.reasons.push('Valid company website required');
      if (rules.requireLinkedIn && !profile) row.reasons.push('Valid personal LinkedIn URL required');
      const analysis = data.opener ? analyzeCopy(data.opener) : null;
      row.naturalness = analysis?.naturalness ?? null;
      row.spamRisk = analysis?.score ?? null;
      row.evidence = evidenceIssues(data, analysis);
      row.reasons.push(...row.evidence);
      if (mx?.status === 'missing') row.reasons.push('No explicit MX records');
      if (mx && mx.status !== 'missing' && !validMX(mx)) row.reasons.push('MX lookup unverified');
      if (row.reasons.length) row.status = 'Manual Review';
      row.dedupDomain = websiteDomain || emailDomain.replace(/^www\./, '');
      return row;
    }
    const rows = [];
    for (let index=0; index<records.length; index++) {
      if (index && index%128===0) yield index;
      rows.push(inspect(records[index],index));
    }

    // A second record must not bypass a reported catch-all or invalid mailbox.
    const catchDomains = new Set(), failedEmails = new Set(), deadDomains = new Set(), reviewEmails = new Set();
    // Connected components carry opt-outs through merged records in any order.
    // Never join on company name, domain, empty identifiers or generated IDs.
    const identities = new Map(), veto = new Set(), optedOut = new Set(), alternateVeto = new Set();
    const parent = new Int32Array(rows.length).fill(-1);
    function root(i) {
      while (parent[i] >= 0) {
        if (parent[parent[i]] >= 0) parent[i] = parent[parent[i]];
        i = parent[i];
      }
      return i;
    }
    function connect(key, i) {
      const prior = identities.get(key);
      if (prior === undefined) { identities.set(key, i); return; }
      let a = root(prior), b = root(i);
      if (a === b) return;
      if (parent[a] > parent[b]) [a,b] = [b,a];
      parent[a] += parent[b];
      parent[b] = a;
    }
    for (const row of rows) {
      if (row.index && row.index%4096===0) yield rows.length;
      if (row.catchAll && row.emailDomain) catchDomains.add(row.emailDomain);
      if (row.emailDomain && (['null','nxdomain'].includes(row.mx?.status) ||
          ((row.dead || row.parked) && (!row.websiteDomain || row.websiteDomain === row.emailDomain)))) deadDomains.add(row.emailDomain);
      if ((row.signals.review || row.invalidDate || row.stale || row.bounceDate) && row.emailDomain) reviewEmails.add(row.data.email);
      if ((row.hardFailure || row.knownBad || row.code === 'suppression') && row.emailDomain) failedEmails.add(row.data.email);
      if (row.emailDomain) connect(row.data.email,row.index);
      if (row.raw.id && validFallback(row.raw.id)) connect('id:'+row.raw.id,row.index);
      if (row.profile) connect('profile:'+row.profile.toLowerCase(),row.index);
      const cells = records[row.index];
      for (const i of mapping.safety?.id ?? []) {
        if (i === mapping.id) continue;
        const id = cells[i]?.trim();
        if (validFallback(id)) connect('id:'+id,row.index);
      }
      for (const i of mapping.safety?.linkedin ?? []) {
        if (i === mapping.linkedin) continue;
        const profile = personalProfile(cells[i]?.trim());
        if (profile) connect('profile:'+profile.toLowerCase(),row.index);
      }
    }
    for (const row of rows) {
      if (row.code === 'suppression' || row.knownBad) veto.add(root(row.index));
      if (row.signals.optedOut) optedOut.add(root(row.index));
    }
    // Block the exact alternate mailbox, without merging two people who happen
    // to share an assistant or propagating that match to unrelated addresses.
    if (optedOut.size) {
      for (const row of rows) {
        if (row.index && row.index%4096===0) yield rows.length;
        if (!optedOut.has(root(row.index))) continue;
        for (const value of row.alternateEmails ?? []) alternateVeto.add(value);
        if (!row.emailDomain && row.data.email) {
          for (const value of mailboxList(row.data.email)) alternateVeto.add(value);
        }
      }
    }
    for (const row of rows) {
      if (row.index && row.index%4096===0) yield rows.length;
      const linkedOptOut = optedOut.size && optedOut.has(root(row.index));
      if (linkedOptOut || alternateVeto.has(row.data.email)) {
        row.consentBlocked = true;
        row.status = 'Excluded';
        row.code = 'suppression';
        row.reasons = [row.signals.optedOut ? 'Source reports an opt-out' :
          linkedOptOut ? 'Linked contact opted out' : 'Alternate email of an opted-out contact'];
        continue;
      }
      if (row.status === 'Excluded') continue;
      if (deadDomains.has(row.emailDomain) || failedEmails.has(row.data.email) ||
          veto.has(root(row.index))) {
        row.status = 'Excluded';
        row.code = 'duplicate';
        row.reasons = ['Conflicting blocked contact or dead domain'];
      } else if (!row.catchAll && catchDomains.has(row.emailDomain)) {
        row.status = 'Manual Review';
        row.verified = false;
        row.catchAll = row.quarantine = true;
        row.catchScore = assessContact({...row.raw,catchAll:'yes'},row.data.email,row.mx,now).catchScore;
        row.reasons.push('Reported catch-all domain');
      } else if (reviewEmails.has(row.data.email) && !row.signals.review && !row.invalidDate && !row.stale && !row.bounceDate) {
        row.status = 'Manual Review';
        row.verified = false;
        row.reasons.push('Conflicting verification requires review');
      }
    }
    const usedEmails = new Set();
    const usedProfiles = new Set();
    for (const status of ['Ready', 'Manual Review']) {
      for (const row of rows) {
        if (row.index && row.index%4096===0) yield rows.length;
        if (row.status !== status) continue;
        const repeatEmail = row.data.email && usedEmails.has(row.data.email);
        const profile = row.profile.toLowerCase();
        const repeatProfile = profile && usedProfiles.has(profile);
        if (repeatEmail || repeatProfile) {
          row.status = 'Excluded';
          row.code = 'duplicate';
          row.reasons = [repeatEmail ? 'Duplicate email' : 'Duplicate LinkedIn profile'];
        } else {
          if (row.data.email) usedEmails.add(row.data.email);
          if (profile) usedProfiles.add(profile);
        }
      }
    }
    const cap = rules.cap ?? 1;
    if (cap > 0) {
      const groups = new Map();
      for (const row of rows) {
        if (row.index && row.index%4096===0) yield rows.length;
        if (row.status !== 'Ready' || !row.dedupDomain) continue;
        if (!groups.has(row.dedupDomain)) groups.set(row.dedupDomain, []);
        groups.get(row.dedupDomain).push(row);
      }
      for (const group of groups.values()) {
        if (group.length <= cap) continue;
        group.sort((a, b) => titlePriority(a.data.title) - titlePriority(b.data.title) || a.index - b.index);
        for (const row of group.slice(cap)) {
          row.status = 'Manual Review';
          row.code = 'cap';
          row.reasons.push('Company contact cap');
        }
      }
    }
    if (rules.mxApplied) {
      for (const row of rows) {
        if (row.status !== 'Ready' || (row.mx && !row.mx.imported)) continue;
        row.status = 'Manual Review';
        row.code = 'mx-pending';
        row.reasons.push('MX not checked for this row');
      }
    }
    // Retain the completed decision even if a view later relabels a row.
    for (const row of rows) row.auditedStatus = row.status;
    return rows;
  }

  return { fields, platformHeaders, baseKeys, detect, setMapping, keyOf, domain, suppression, run, auditSteps, buildExport, checkedCSV, cleanFirst, cleanCompany, copyIssues, neutralOpener };
})();

export default Audit;
export function campaignSuppression(entries = []) {
  const stop = Audit.suppression(entries);
  for (const host of policy.blockedDomains) stop.domains.add(host);
  return stop;
}

// Report bad lines without their contents, which can be private addresses.
export function parseBlocklist(text) {
  const entries = [];
  const invalid = [];
  text.split(/\r\n?|\n/).forEach((line, i) => {
    for (const raw of line.split(/[,;]+/)) {
      const value = raw.trim().replace(/^"|"$/g,'');
      if (!value) continue;
      const item = Audit.suppression([value]);
      if (!item.emails.size && !item.domains.size) invalid.push(i + 1);
      else entries.push(...item.emails,...item.domains);
    }
  });
  return { entries: [...new Set(entries)], invalid };
}

// A malformed edit never replaces the last valid list, even partially.
export function blocklistEntries(text) {
  const { entries, invalid } = parseBlocklist(text);
  if (invalid.length) throw Error('Check email or domain on line(s) ' + [...new Set(invalid)].slice(0,8).join(', ') + '. Use commas or newlines.');
  return entries;
}

export function mergeBlocklist(existing, incoming, replace = false) {
  const next = new Set(replace ? [] : existing);
  for (const value of incoming) next.add(value);
  return [...next];
}

export function readSuppression(text, filename) {
  let values;
  if (/\.txt$/i.test(filename)) values = [text];
  else {
    const parsed = CSV.parse(text, { skipEmptyLines:'greedy' });
    if (parsed.errors.length) throw Error(parsed.errors[0].message);
    const [headers = [], ...records] = parsed.data;
    if (records.some(row => row.length !== headers.length)) throw Error('Mismatched suppression columns.');
    const {addresses,websites} = Audit.detect(headers).safety;
    const columns = headers.flatMap((name, i) => {
      return addresses.includes(i) || websites.has(i) || /^(blocked|suppression)(domain|email)$/.test(Audit.keyOf(name)) ? [i] : [];
    });
    values = columns.length ? records.flatMap(row => columns.map(i => row[i])) : parsed.data.flat();
  }
  const tokens = blocklistEntries(values.join('\n'));
  if (!tokens.length) throw Error('No usable list. Use Email and Domain headers or one entry per line.');
  return tokens;
}

export function clayResearchInputs(rows, includeCompanies) {
  const contacts = rows.filter(row => row.status === 'Ready');
  const companies = includeCompanies ? companyOnlyRows(rows, contacts) : [];
  return contacts.concat(companies).filter(row => row.companyValid && row.websiteDomain)
    .map(row => ({ Clean_Company_Name: row.normalizedCompany, Domain: row.websiteDomain }));
}
export const { fields, detect, setMapping, keyOf, domain, suppression, run, auditSteps, cleanFirst, cleanCompany, neutralOpener } = Audit;

export function estimateClay(rows, perRow, creditPrice, auditCost) {
  const valid = (value) => Number.isFinite(value) && value >= 0;
  const credits = valid(rows) && valid(perRow) && valid(rows * perRow) ? rows * perRow : null;
  const value = credits !== null && valid(creditPrice) && valid(credits * creditPrice) ? credits * creditPrice : null;
  const roi = value !== null && valid(auditCost) && auditCost > 0 ? ((value - auditCost) / auditCost) * 100 : null;
  return { rows, perRow, credits, value, roi: Number.isFinite(roi) ? roi : null };
}
