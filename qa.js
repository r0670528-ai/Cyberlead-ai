'use strict';

const LaunchQA = (() => {
  const audit = typeof module === 'object' && module.exports ? require('./audit.js') : Audit;

  function contactKeys({ id, linkedin, email }) {
    let profile = '';
    try {
      const url = new URL(/^https?:/i.test(linkedin) ? linkedin : 'https://' + linkedin);
      if (/(^|\.)linkedin\.com$/i.test(url.hostname) && /^\/(in|pub)\/[^/]+/i.test(url.pathname)) {
        profile = url.pathname.toLowerCase().replace(/\/+$/, '');
      }
    } catch { /* Ignore unusable profile URLs. */ }
    return [id, profile, email].flatMap((value, index) => value ? [index + ':' + value] : []);
  }

  function snapshot(rows, suppression) {
    return {
      date: new Date().toISOString(),
      approved: rows.filter((row) => row.status === 'Ready').map(({ data }) =>
        [data.id, contactKeys({ ...data, id: '', email: '' })[0]?.slice(2) ?? '', data.email, Boolean(data.opener)]),
      blocked: [...new Set(rows.filter((row) => row.code === 'suppression').flatMap(({ data }) => contactKeys(data)))],
      emails: [...suppression.emails],
      domains: [...suppression.domains],
    };
  }

  function compare(saved, records, mapping) {
    const incoming = records.map((cells) => Object.fromEntries(audit.fields.map(({ key }) =>
      [key, (cells[mapping[key]] ?? '').trim()])));
    const incomingKeys = incoming.map((row) => contactKeys({ ...row, email: row.email.toLowerCase() }));
    const original = new Map();
    const counts = new Map();
    const blocked = new Set(saved.blocked);
    const emails = new Set(saved.emails);
    const domains = new Set(saved.domains);
    for (const [id, profile, email, hadOpener] of saved.approved) {
      for (const key of [id && '0:' + id, profile && '1:' + profile, '2:' + email].filter(Boolean)) {
        original.set(key, original.has(key) ? null : { email, hadOpener });
      }
    }
    for (const keys of incomingKeys) {
      for (const key of keys) counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return incoming.map((row, index) => {
      const keys = incomingKeys[index];
      const email = row.email.toLowerCase();
      const before = keys.map((key) => counts.get(key) === 1 && original.get(key)).find(Boolean);
      const issues = [];
      if (keys.some((key) => blocked.has(key)) || emails.has(email) ||
          [audit.domain(row.website), email.split('@')[1]?.replace(/^www\./, '')].some((host) => domains.has(host))) {
        issues.push('Previously blocked contact');
      }
      if (before?.email !== undefined && before.email !== email) issues.push('Email changed');
      if (before?.hadOpener && !row.opener) issues.push('Personalization missing');
      return { index, issues, matched: Boolean(before) };
    });
  }

  function reviewSample(rows, limit = 12) {
    const groups = ['Ready', 'Manual Review', 'Excluded'].map((label) => rows.filter((row) => row.status === label));
    const sample = [];
    for (let i = 0; sample.length < limit && groups.some((group) => i < group.length); i++) {
      for (const group of groups) if (group[i] && sample.length < limit) sample.push(group[i]);
    }
    return sample;
  }

  function dryRun(template, row, headers, cells) {
    const values = new Map();
    headers.forEach((header, index) => {
      const key = audit.keyOf(header);
      values.set(key, values.has(key) ? '' : cells[index]);
    });
    for (const { key, label, aliases } of audit.fields) {
      for (const alias of [key, label, ...aliases.split('|')]) values.set(audit.keyOf(alias), row.data[key]);
    }
    const text = template.replace(/\{\{\s*([\p{L}\p{N}_. -]+)\s*\}\}/gu, (placeholder, name) =>
      values.get(audit.keyOf(name)) || placeholder);
    const words = (text.match(/[\p{L}\p{N}]+(?:[’'-][\p{L}\p{N}]+)*/gu) ?? []).length;
    const matches = [...text.matchAll(/\b(?:free|guarantee|discount|buy\s+now)\b|\b100%(?!\d)/gi)];
    return { text, words, matches, issues: audit.copyIssues(text) };
  }

  async function dns(name, type, signal) {
    const request = new URL('https://cloudflare-dns.com/dns-query');
    request.search = new URLSearchParams({ name, type });
    const timeout = AbortSignal.timeout(6500);
    const response = await fetch(request, {
      headers: { Accept: 'application/dns-json' },
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
    });
    if (!response.ok) throw new Error('DNS service returned HTTP ' + response.status);
    const result = await response.json();
    if (![0, 3].includes(result.Status) || result.TC) throw new Error('DNS query could not be verified');
    const code = type === 'MX' ? 15 : 16;
    return { status: result.Status === 3 ? 'nxdomain' : 'ok',
      records: (result.Answer ?? []).filter((answer) => answer.type === code).map((answer) => answer.data) };
  }

  function mxResult(answer) {
    if (answer.status === 'nxdomain') return { status: 'nxdomain' };
    const hosts = answer.records.map((record) => record.trim().split(/\s+/)[1]?.toLowerCase()).filter(Boolean);
    if (!hosts.length) return { status: 'missing' };
    if (hosts.length === 1 && hosts[0] === '.') return { status: 'null' };
    const on = (hostname, suffix) => hostname === suffix || hostname.endsWith('.' + suffix);
    const providers = hosts.map((host) => {
      host = host.replace(/\.$/, '');
      if (on(host, 'aspmx.l.google.com') || host === 'smtp.google.com') return 'Google Workspace';
      if (on(host, 'mail.protection.outlook.com') || on(host, 'mail.eo.outlook.com')) return 'Microsoft 365';
      return 'Custom/Gateway';
    });
    return { status: 'found', provider: new Set(providers).size === 1 ? providers[0] : 'Custom/Gateway', hosts };
  }

  function txtRecords(answer, version) {
    return answer.records.map((record) => record.trim().replace(/"\s+"/g, '').replace(/^"|"$/g, ''))
      .filter((record) => new RegExp('^v=' + version + '(?:[;\\s]|$)', 'i').test(record));
  }

  // Store the two small launch-pack members in a standards-compatible ZIP.
  function zip(files) {
    const encoder = new TextEncoder();
    const chunks = [];
    const central = [];
    const crcTable = Uint32Array.from({ length: 256 }, (_, n) => {
      for (let i = 0; i < 8; i++) n = (n >>> 1) ^ ((n & 1) ? 0xedb88320 : 0);
      return n;
    });
    let offset = 0;
    let centralSize = 0;
    for (const [filename, text] of Object.entries(files)) {
      const name = encoder.encode(filename);
      const body = encoder.encode(text);
      let crc = 0xffffffff;
      for (const byte of body) crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 255];
      crc ^= 0xffffffff;
      const local = new Uint8Array(30 + name.length);
      const lv = new DataView(local.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(12, 33, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, body.length, true);
      lv.setUint32(22, body.length, true);
      lv.setUint16(26, name.length, true);
      local.set(name, 30);
      const entry = new Uint8Array(46 + name.length);
      const ev = new DataView(entry.buffer);
      ev.setUint32(0, 0x02014b50, true);
      ev.setUint16(4, 20, true);
      ev.setUint16(6, 20, true);
      ev.setUint16(14, 33, true);
      ev.setUint32(16, crc, true);
      ev.setUint32(20, body.length, true);
      ev.setUint32(24, body.length, true);
      ev.setUint16(28, name.length, true);
      ev.setUint32(42, offset, true);
      entry.set(name, 46);
      chunks.push(local, body);
      central.push(entry);
      offset += local.length + body.length;
      centralSize += entry.length;
    }
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true);
    end.setUint16(8, central.length, true);
    end.setUint16(10, central.length, true);
    end.setUint32(12, centralSize, true);
    end.setUint32(16, offset, true);
    return new Blob([...chunks, ...central, end.buffer], { type: 'application/zip' });
  }

  return { snapshot, compare, reviewSample, dryRun, dns, mxResult, txtRecords, zip };
})();

if (typeof module === 'object' && module.exports) module.exports = LaunchQA;
