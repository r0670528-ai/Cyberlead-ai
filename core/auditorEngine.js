import CSV from './csv.js';
import { copyIssues } from './spamShield.js';
export { dns, mxResult, auditDomain } from './dns.js';
export { CSV, copyIssues };

const Audit = (() => {
  const fields = [
    { key: 'email', label: 'Email', aliases: 'email|work email|founder email|business email|email address|primary email|verified email|corporate email|person email|contact email|professional email' },
    { key: 'first', label: 'First Name', aliases: 'first name|given name|contact first name|person first name|fname' },
    { key: 'last', label: 'Last Name', aliases: 'last name|surname|family name|contact last name|person last name|lname' },
    { key: 'company', label: 'Company Name', aliases: 'company name|company name for emails|company|account name|organization name|organization|employer|company legal name' },
    { key: 'website', label: 'Website / Domain', aliases: 'company domain|domain|corporate website|company website|website|website url|company website url|company url|organization website|website / domain|organization domain' },
    { key: 'linkedin', label: 'LinkedIn URL', aliases: 'person linkedin url|linkedin url|linkedin|linkedin profile url|contact linkedin url|person linkedin|linkedin profile|company linkedin url' },
    { key: 'opener', label: 'Opener / Personalization', aliases: 'opener|icebreaker|personalization|personalisation|first line|opening line|personalized opener' },
    { key: 'source', label: 'Source URL', aliases: 'source url|opener source url|evidence url|personalization source|source link' },
    { key: 'title', label: 'Job Title', aliases: 'job title|title|position|role|person title|headline' },
    { key: 'verification', label: 'Email Verification Status', aliases: 'verification|email verification status|email status|verification status|deliverability status|catch all|is catch all|accept all|is accept all|catchall|email verification|email deliverability|email result|email verification result' },
    { key: 'id', label: 'Contact ID', aliases: 'cyberlead contact id|contact id|lead id|external record id|person id|apollo contact id' },
  ];
  const neutralOpener = 'I wanted to introduce myself and see if a quick conversation would be useful.';
  const baseKeys = ['email', 'first', 'last', 'company', 'website', 'linkedin'];
  const extraKeys = ['opener', 'source', 'title', 'id'];
  const platformHeaders = {
    instantly: ['email', 'firstName', 'lastName', 'companyName', 'website', 'linkedIn', 'personalization'],
    smartlead: ['email', 'first_name', 'last_name', 'company_name', 'website', 'linkedin_url', 'opener'],
    lemlist: ['email', 'firstName', 'lastName', 'companyName', 'companyDomain', 'linkedinUrl', 'icebreaker'],
    universal: ['Email', 'First Name', 'Last Name', 'Company Name', 'Website / Domain', 'LinkedIn URL', 'Opener'],
  };
  const free = new Set('gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.fr yahoo.de yahoo.co.jp ymail.com rocketmail.com hotmail.com hotmail.co.uk hotmail.fr outlook.com live.com msn.com aol.com icloud.com me.com mac.com mail.ru inbox.ru list.ru bk.ru yandex.ru yandex.com ya.ru proton.me protonmail.com pm.me gmx.com gmx.de mail.com zoho.com'.split(' '));
  const roles = new Set('info support sales admin contact hello office help team billing marketing careers hr jobs enquiries inquiries accounts service reception'.split(' '));
  const disposable = new Set('mailinator.com guerrillamail.com guerrillamail.net sharklasers.com 10minutemail.com yopmail.com tempmail.com temp-mail.org trashmail.com dispostable.com getnada.com maildrop.cc throwawaymail.com'.split(' '));
  const typo = /(?:^|\.)(?:gmial|gmai|gmal|yaho|outlok|hotmial)\.[a-z.]+$|\.con$/i;
  const keyOf = (value) => value.toLowerCase().replace(/[^a-z0-9]/g, '');
  const guardedDomain = (host) => typo.test(host) || host.split('.').some((_, index, parts) => disposable.has(parts.slice(index).join('.')));

  function detect(headers) {
    const keys = headers.map(keyOf);
    return Object.fromEntries(fields.map(({ key, aliases }) => [
      key, aliases.split('|').map((alias) => keys.indexOf(keyOf(alias))).find((index) => index >= 0) ?? -1,
    ]));
  }

  function domain(value) {
    if (!value || /\s/.test(value)) return '';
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

  function cleanCompany(value) {
    const trimEnd = (name) => name.replace(/[\s.,;:!?\-–—]+$/g, '');
    let name = trimEnd(value.replace(/\s+/g, ' ').trim());
    const suffix = /(?:^|[\s,]+)(?:LLC|INC|LTD|GMBH|CORP|CO|LP|PLC)$/i;
    while (suffix.test(name)) name = trimEnd(name.replace(suffix, ''));
    return name;
  }

  function cleanFirst(value) {
    if (value !== value.toUpperCase() && value !== value.toLowerCase()) return value;
    return value.toLowerCase().replace(/(^|[\s.'’\-])\p{L}/gu, (letter) => letter.toUpperCase());
  }

  function evidenceIssues(data) {
    if (!data.opener || data.opener === neutralOpener) return [];
    const issues = copyIssues(data.opener);
    if (!data.source) issues.push('Missing source_url');
    else if (!/^https?:\/\//i.test(data.source) || !domain(data.source)) issues.push('Invalid source_url');
    return issues;
  }

  function titlePriority(title) {
    const priority = [/\b(?:founder|co-founder)\b/i, /\b(?:ceo|chief executive officer)\b/i, /\bowner\b/i,
      /\b(?:[es]?vp|vice president)\b/i, /\bhead\b/i].findIndex((pattern) => pattern.test(title));
    return priority < 0 ? 5 : priority;
  }

  function validLinkedIn(value) {
    try {
      const url = new URL(/^https?:\/\//i.test(value) ? value : 'https://' + value);
      return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password &&
        /(?:^|\.)linkedin\.com$/i.test(url.hostname) && /^\/(?:in|company|school|pub)\/[^/]+/i.test(url.pathname);
    } catch {
      return false;
    }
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

  function run(records, mapping, rules, stop) {
    const rows = records.map((cells, index) => {
      const raw = Object.fromEntries(fields.map(({ key }) => [key, (cells[mapping[key]] ?? '').trim()]));
      const email = raw.email.toLowerCase();
      const emailDomain = validEmail(email) ? email.split('@')[1] : '';
      const parsedWebsite = domain(raw.website);
      const websiteDomain = guardedDomain(parsedWebsite) ? '' : parsedWebsite;
      const company = rules.cleanCompany === false ? raw.company : cleanCompany(raw.company);
      const data = {
        ...raw, email, id: raw.id || (rules.contactPrefix ? rules.contactPrefix + '-' + (index + 1) : ''),
        first: rules.cleanFirst ? cleanFirst(raw.first) : raw.first, company,
        website: rules.normalize && websiteDomain ? websiteDomain : raw.website, linkedin: raw.linkedin,
      };
      const normalizedCompany = cleanCompany(raw.company);
      const companyValid = /\p{L}/u.test(normalizedCompany) && !/^(unknown|none|null|n\/a|private|stealth|company name|company_name)$/i.test(normalizedCompany) && !/{{|}}|https?:\/\/|@/i.test(normalizedCompany);
      const mx = rules.mx?.get(emailDomain);
      const row = { index, raw, data, emailDomain, websiteDomain, companyValid, normalizedCompany, status: 'Ready', reasons: [], code: '', cleanedCompany: company !== raw.company, mx };
      const exclude = (code, reason) => Object.assign(row, { status: 'Excluded', code, reasons: [reason] });
      if (stop.emails.has(email) || [parsedWebsite, emailDomain.replace(/^www\./, '')].some((host) => stop.domains.has(host))) {
        return exclude('suppression', 'Matched the suppression list');
      }
      if (rules.excluded?.has(index)) return exclude('user', 'Excluded during guided review');
      if (emailDomain && guardedDomain(emailDomain)) {
        return exclude('guard', 'Deliverability Typo Guard: disposable provider or likely domain typo');
      }
      if (!emailDomain && (email || !websiteDomain || !companyValid)) return exclude('syntax', email ? 'Invalid email syntax' : 'Email is missing or unmapped');
      if (!emailDomain) row.reasons.push('Email is missing or unmapped');
      if (free.has(emailDomain)) return exclude('free', 'Free email provider');
      if (mx?.status === 'null') return exclude('mx', 'Null MX: domain does not accept email');
      if (mx?.status === 'nxdomain') return exclude('mx', 'Email domain does not exist');

      if (roles.has(email.split('@')[0].split('+')[0])) row.reasons.push('Role-based mailbox');
      if (/^(?:catch[\s_-]*all|accept[\s_-]*all|true|yes|1)$/i.test(raw.verification)) row.reasons.push('Reported catch-all domain');
      const namePattern = /^\p{L}[\p{L}\p{M}]*(?:[\s.'’\-]+\p{L}[\p{L}\p{M}]*)*\.?$/u;
      if (!namePattern.test(raw.first) || /^(unknown|none|null|first name|test)$/i.test(raw.first)) row.reasons.push('First name needs verification');
      if (!companyValid) row.reasons.push('Company name needs verification');
      if (parsedWebsite && !websiteDomain) row.reasons.push('Deliverability Typo Guard: company domain needs verification');
      if (rules.requireWebsite && !websiteDomain) row.reasons.push('Valid company website required');
      if (rules.requireLinkedIn && !validLinkedIn(raw.linkedin)) row.reasons.push('Valid LinkedIn URL required');
      row.evidence = evidenceIssues(data);
      row.reasons.push(...row.evidence);
      if (mx?.status === 'missing') row.reasons.push('No explicit MX records');
      if (mx?.status === 'error') row.reasons.push('MX lookup unverified');
      if (row.reasons.length) row.status = 'Manual Review';
      row.dedupDomain = websiteDomain || emailDomain.replace(/^www\./, '');
      return row;
    });

    const usedEmails = new Set();
    for (const status of ['Ready', 'Manual Review']) {
      for (const row of rows) {
        if (row.status !== status) continue;
        const repeatEmail = row.data.email && usedEmails.has(row.data.email);
        if (repeatEmail) {
          row.status = 'Excluded';
          row.code = 'duplicate';
          row.reasons = ['Duplicate email'];
        } else {
          usedEmails.add(row.data.email);
        }
      }
    }
    const cap = rules.cap ?? 1;
    if (cap > 0) {
      const groups = new Map();
      for (const row of rows) {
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
        if (row.status !== 'Ready' || row.mx) continue;
        row.status = 'Manual Review';
        row.code = 'mx-pending';
        row.reasons.push('MX not checked for this row');
      }
    }
    return rows;
  }

  function buildExport(rows, kind, includeCompanies, platform = 'instantly', provider = '') {
    if (!['clay', 'instantly', 'review'].includes(kind)) throw new Error('Unknown export.');
    const segments = rows.filter((row) => row.status === (kind === 'review' ? 'Manual Review' : 'Ready') &&
      (!provider || row.mx?.provider === provider));
    const extra = extraKeys.filter((key) => segments.some((row) => row.data[key]));
    const columnNames = platformHeaders[platform] ?? platformHeaders.instantly;
    const headers = [...(kind === 'instantly' ? columnNames : platformHeaders.universal).slice(0, 6)];
    const extraHeaders = { opener: kind === 'instantly' ? columnNames[6] : 'Opener', source: 'source_url', title: 'job_title', id: 'cyberlead_contact_id' };
    headers.push(...extra.map((key) => extraHeaders[key]));
    if (kind === 'review') headers.push('Review_Reason');
    if (kind === 'clay') {
      headers[3] = 'Clean_Company_Name';
      headers[4] = 'Domain';
      headers.push('Record_Type');
    }
    const data = segments.map((row) => {
      const line = [...baseKeys, ...extra].map((key) => {
        if (key === 'website' && kind === 'clay') return row.websiteDomain || row.dedupDomain;
        if (key === 'website' && kind === 'instantly' && platform === 'lemlist') return row.websiteDomain;
        if (key === 'company' && kind === 'clay') return row.normalizedCompany;
        return row.data[key] ?? '';
      });
      if (kind === 'review') line.push(row.reasons.join('; '));
      if (kind === 'clay') line.push('Contact');
      return line;
    });
    if (kind === 'clay' && includeCompanies) {
      const exportedDomains = new Set(segments.map((row) => row.websiteDomain || row.dedupDomain));
      for (const row of rows) {
        if (row.status !== 'Manual Review' || !row.websiteDomain || !row.companyValid || exportedDomains.has(row.websiteDomain)) continue;
        exportedDomains.add(row.websiteDomain);
        data.push(['', '', '', row.normalizedCompany, row.websiteDomain, '', ...extra.map(() => ''), 'Company']);
      }
    }
    return { headers, data };
  }

  function checkedCSV(Papa, { headers, data }) {
    if (!data.length) throw new Error('This export has no matching records.');
    const original = [headers, ...data];
    const dangerous = /^[=+\-@\t\r\n]/;
    const safe = original.map((row) => row.map((value) => dangerous.test(value) ? "'" + value : value));
    const csv = '\uFEFF' + Papa.unparse(safe, { delimiter: ',', newline: '\r\n', quotes: true });
    const parsed = Papa.parse(csv, { delimiter: ',', newline: '\r\n', skipEmptyLines: false, dynamicTyping: false });
    if (parsed.errors.length || parsed.data.length !== original.length) throw new Error('CSV integrity check failed: unexpected row count or parse error.');
    parsed.data.forEach((row, index) => {
      if (original[index].length !== headers.length || row.length !== headers.length ||
          row.some((value, column) => value !== safe[index][column])) {
        throw new Error('CSV integrity check failed at line ' + (index + 1) + ': a field changed or shifted.');
      }
    });
    return { csv, rows: data.length, columns: headers.length };
  }

  return { fields, platformHeaders, baseKeys, detect, keyOf, domain, suppression, run, buildExport, checkedCSV, cleanFirst, cleanCompany, copyIssues, neutralOpener };
})();

export default Audit;
export const { fields, platformHeaders, baseKeys, detect, keyOf, domain, suppression, run, buildExport, checkedCSV, cleanFirst, cleanCompany, neutralOpener } = Audit;

export function estimateClay(rows, perRow, creditPrice, auditCost) {
  const valid = (value) => Number.isFinite(value) && value >= 0;
  const credits = valid(rows) && valid(perRow) && valid(rows * perRow) ? rows * perRow : null;
  const value = credits !== null && valid(creditPrice) && valid(credits * creditPrice) ? credits * creditPrice : null;
  const roi = value !== null && valid(auditCost) && auditCost > 0 ? ((value - auditCost) / auditCost) * 100 : null;
  return { rows, perRow, credits, value, roi: Number.isFinite(roi) ? roi : null };
}
