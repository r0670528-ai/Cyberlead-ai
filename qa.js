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
      approved: rows.filter((row) => row.status === 'Ready').map(({ data, verified }) =>
        [data.id, contactKeys({ ...data, id: '', email: '' })[0]?.slice(2) ?? '', data.email, Boolean(data.opener), Number(Boolean(verified))]),
      blocked: [...new Set(rows.filter((row) => row.code === 'suppression').flatMap(({ data }) => contactKeys(data)))],
      emails: [...suppression.emails],
      domains: [...suppression.domains],
    };
  }

  function compare(saved, records, mapping) {
    const checked = audit.run(records, mapping, {cap:0, strictVerification:true},
      audit.campaignSuppression([...saved.emails,...saved.domains]));
    const incoming = checked.map(row => row.raw);
    const incomingKeys = incoming.map((row) => contactKeys({ ...row, email: row.email.toLowerCase() }));
    const original = new Map();
    const counts = new Map();
    const blocked = new Set(saved.blocked);
    const emails = new Set(saved.emails);
    const domains = new Set(saved.domains);
    const seen = new Set();
    for (const [position, [id, profile, email, hadOpener, verified]] of saved.approved.entries()) {
      const contact = { email, hadOpener, verified, position };
      for (const key of [id && '0:' + id, profile && '1:' + profile, '2:' + email].filter(Boolean)) {
        original.set(key, original.has(key) ? null : contact);
      }
    }
    for (const keys of incomingKeys) {
      for (const key of keys) counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    const diff = incoming.map((row, index) => {
      const keys = incomingKeys[index];
      const email = row.email.toLowerCase();
      const matches = new Set(keys.map(key => original.get(key)).filter(Boolean));
      const before = keys.map(key => counts.get(key) === 1 && original.get(key)).find(Boolean);
      const issues = [];
      if (keys.some(key => counts.get(key) > 1 || original.get(key) === null)) issues.push('Duplicate contact identifier');
      if (matches.size > 1) issues.push('Conflicting identifiers');
      if (before) seen.add(before.position);
      else if (!matches.size) issues.push('Not in approved baseline');
      if (keys.some((key) => blocked.has(key)) || emails.has(email) ||
          [audit.domain(row.website), email.split('@')[1]?.replace(/^www\./, '')].some((host) => domains.has(host))) {
        issues.push('Previously blocked contact');
      }
      if (before?.email !== undefined && before.email !== email) issues.push('Email changed');
      if (before?.hadOpener && !row.opener) issues.push('Personalization missing');
      const current = checked[index];
      if (before && current.status !== 'Ready') {
        const reason = current.signals.blocked || current.reasons.join('; ');
        const label = current.knownBad || before.verified && !current.verified
          ? 'Verification status changed' : 'Approval lost';
        issues.push(label + ' · Ready → ' + current.status + ' (' + reason + ')');
      }
      return { index, issues, matched: Boolean(before) && matches.size === 1 };
    });
    saved.approved.forEach((_, position) => {
      if (!seen.has(position)) diff.push({ position, matched:false, issues:['Approved contact missing from import'] });
    });
    return diff;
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
    const text = Shield.renderVariables(template, name => values.get(audit.keyOf(name)));
    const report = SpamShield.analyzeCopy(text);
    const matches = report.matches.map((match) => Object.assign([match.text], { index: match.index }));
    return { text, words: report.words, matches, issues: report.issues };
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

  return { snapshot, compare, reviewSample, dryRun, dns: Audit.dns, mxResult: Audit.mxResult, zip };
})();
