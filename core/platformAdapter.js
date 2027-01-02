import { blockedForExport, preExportGuard } from './complianceShield.js';

export const platforms = Object.freeze({
  instantly: 'Instantly', smartlead: 'Smartlead', lemlist: 'Lemlist', reply: 'Reply.io',
  woodpecker: 'Woodpecker', heyreach: 'HeyReach', expandi: 'Expandi', universal: 'Universal CSV',
});

// Source fingerprints are hints. Ambiguous exports still use column-by-column mapping.
const schemas = [
  ['Sales Navigator', 'salesnavigator|salesnavurl|profilelinksn|salesprofileurl|leadprofileurl|linkedinprofilelink|profileurl,connectiondegree|profileurl,jobtitle,companyname'],
  ['Apollo', 'apollo|companynameforemails|emailconfidence|emailstatus,seniority|emailstatus,personlinkedinurl|emailstatus,companyname'],
  ['Prospeo', 'prospeo|personemail,personfirstname|personlinkedinurl,companywebsite'],
  ['Clay', 'clay|cleancompanyname|workemail,linkedinurl,domain|findworkemail|enrichcompany|personalization,sourceurl'],
  ['Hunter.io', 'hunter|confidence,domain|emailaddress,confidence|emailscore|verificationstatus,domain,sources'],
  ['Lusha', 'lusha|workemail1|email1,phone1|companylinkedin,contactlinkedin|contactfirstname,contactlastname,workemail'],
  ['Snov.io', 'snov|emails,prospectlist|prospectid|emailvalidation|emailstatus,companydomain,position'],
];
export function detectSchema(headers) {
  const keys = headers.map(header => header.toLowerCase().replace(/[^a-z0-9]/g, ''));
  if (keys.includes('personemail') && keys.includes('personfirstname')) return 'Prospeo';
  const branded = schemas.find(([name]) => keys.some(key => key.startsWith(name.split('.')[0].toLowerCase().replaceAll(' ', ''))));
  if (branded) return branded[0];
  return schemas.find(([, patterns]) => patterns.split('|').some(pattern =>
    pattern.split(',').every(field => keys.includes(field))))?.[0] ?? 'Custom CSV';
}

export const webLimits = Object.freeze({ starter:500, pro:50000, demo:25 });

// Enforce the size of the original import, not a filtered view of that import.
export function webExportAllowed(tier, kind, imported, audited, output = 0) {
  return Object.hasOwn(webLimits, tier) && Number.isSafeInteger(imported) && imported > 0 &&
    imported === audited && imported <= webLimits[tier] &&
    Number.isSafeInteger(output) && output >= 0 && output <= imported &&
    (['review','quarantine'].includes(kind) || (tier !== 'starter' && ['instantly','clay'].includes(kind)));
}

export function eligible(row, platform, provider = '') {
  if (row.previousCatchAll && !row.catchAllConfirmed) return false;
  if (row.auditedStatus !== 'Ready' || row.status !== 'Ready' || row.quarantine || (provider && row.mx?.provider !== provider)) return false;
  if (platform === 'heyreach') return Boolean(row.profile && row.data.first && row.data.last);
  if (platform === 'expandi') return Boolean(row.profile);
  return true;
}

// Only these exports contain actual quarantined mailboxes. Building a preview
// or exporting a domain-only Clay row must never mark an address as downloaded.
export function catchAllExportRows(rows, kind) {
  if (!['review','quarantine'].includes(kind)) return [];
  return rows.filter(row => row.status === 'Manual Review' && row.data.email &&
    (row.catchAll || row.previousCatchAll) && (kind === 'review' || row.quarantine));
}

export const baseKeys = ['email', 'first', 'last', 'company', 'website', 'linkedin'];
export function companyOnlyRows(rows, contacts, stop) {
  const domains = new Set(contacts.map(row => row.websiteDomain || row.dedupDomain));
  return rows.filter(row => {
    if (row.status !== 'Manual Review' || !row.websiteDomain || !row.companyValid || domains.has(row.websiteDomain) ||
        blockedForExport(row,stop)) return false;
    domains.add(row.websiteDomain);
    return true;
  });
}
const extraKeys = ['opener', 'source', 'title', 'id'];
export const platformHeaders = {
  instantly: ['email', 'firstName', 'lastName', 'companyName', 'website', 'linkedIn', 'personalization'],
  smartlead: ['email', 'first_name', 'last_name', 'company_name', 'website', 'linkedin_url', 'opener'],
  lemlist: ['email', 'firstName', 'lastName', 'companyName', 'companyDomain', 'linkedinUrl', 'icebreaker'],
  reply: ['Email', 'First Name', 'Last Name', 'Company', 'Website', 'LinkedIn URL', 'Opener'],
  woodpecker: ['email', 'first_name', 'last_name', 'company', 'website', 'linkedin', 'snippet1'],
  heyreach: ['email', 'firstName', 'lastName', 'companyName', 'website', 'profileUrl', 'opener'],
  expandi: ['email', 'first_name', 'last_name', 'company_name', 'website', 'profile_link', 'custom_message'],
  universal: ['Email', 'First Name', 'Last Name', 'Company Name', 'Website / Domain', 'LinkedIn URL', 'Opener'],
};
export function buildExport(rows, kind, includeCompanies, platform = 'instantly', provider = '', stop) {
  if (!['clay', 'instantly', 'review', 'quarantine'].includes(kind)) throw new Error('Unknown export.');
  if (!Object.hasOwn(platformHeaders, platform)) throw new Error('Unknown platform.');
  const segments = rows.filter(row => {
    if (kind === 'review' || kind === 'quarantine') {
      return row.status === 'Manual Review' && (kind === 'review' || row.quarantine) && !blockedForExport(row,stop);
    }
    return eligible(row, kind === 'clay' ? 'universal' : platform, provider) && preExportGuard(row, stop);
  });
  if (kind === 'quarantine') return {
    headers: ['Email', 'Company', 'Mailbox_Type', 'Catch_All_Risk_100', 'Review_Reason'],
    data: segments.map(row => [row.data.email, row.data.company,
      [row.catchAll && 'Catch-all', row.role && 'Role-based'].filter(Boolean).join(' / '),
      String(row.catchScore ?? ''), row.reasons.join('; ')]),
  };
  if (kind === 'instantly' && ['heyreach', 'expandi'].includes(platform)) {
    const columns = platformHeaders[platform];
    return {
      headers: [columns[5], columns[1], columns[2], columns[3], 'job_title', columns[6]],
      data: segments.map(({profile, data}) => [profile, data.first, data.last, data.company, data.title, data.opener]
        .map(cell => (cell || '').replace(/[\r\n]+/g, ' '))),
    };
  }
  const extra = extraKeys.filter((key) => segments.some((row) => row.data[key]));
  const columnNames = platformHeaders[platform] ?? platformHeaders.instantly;
  const headers = [...(kind === 'instantly' ? columnNames : platformHeaders.universal).slice(0, 6)];
  const extraHeaders = { opener: kind === 'instantly' ? columnNames[6] : 'Opener', source: 'source_url', title: 'job_title', id: 'cyberlead_contact_id' };
  headers.push(...extra.map((key) => extraHeaders[key]));
  const includeStatus = kind === 'review' || segments.some(row => row.verified);
  if (includeStatus) headers.push('Email Status');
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
    if (includeStatus) line.push(row.catchAll ? 'catch_all' : row.verified ? 'verified' :
      row.signals?.review ? 'risky' : '');
    if (kind === 'review') line.push(row.reasons.join('; '));
    if (kind === 'clay') line.push('Contact');
    return line;
  });
  if (kind === 'clay' && includeCompanies) {
    for (const row of companyOnlyRows(rows, segments, stop)) {
      data.push(['', '', '', row.normalizedCompany, row.websiteDomain, '', ...extra.map(() => ''), ...(includeStatus ? [''] : []), 'Company']);
    }
  }
  return { headers, data };
}

export function checkedCSV(Papa, { headers, data }) {
  if (!data.length) throw new Error('This export has no matching records.');
  const original = [headers, ...data];
  const dangerous = /^(?:[\t\r\n]|[\s\p{Cf}]*[=+\-@＝＋－＠])/u;
  const safe = original.map((row) => row.map((value, i) => {
    // Preserve simple signed mailbox names without allowing spreadsheet expressions.
    const mailbox = /^email$/i.test(headers[i]) && /^[+-][a-z0-9._-]+@[a-z0-9.-]+$/i.test(value);
    return !mailbox && dangerous.test(value) ? "'" + value : value;
  }));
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
