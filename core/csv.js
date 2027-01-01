'use strict';

const OfflineCSV = (() => {
  function read(input, delimiter, limit = Infinity, skipEmpty = false) {
    const text = input.replace(/^\uFEFF/, '');
    const data = [];
    const errors = [];
    let row = [];
    let value = '';
    let quoted = false;
    let closed = false;
    let endedRow = false;
    const emitField = () => {
      row.push(value);
      value = '';
      closed = false;
    };
    const emitRow = () => {
      emitField();
      if (!skipEmpty || row.some(value => value.trim())) data.push(row);
      row = [];
    };
    for (let i = 0; i < text.length; i++) {
      const char = text[i];
      endedRow = false;
      if (quoted) {
        if (char !== '"') value += char;
        else if (text[i + 1] === '"') { value += '"'; i++; }
        else { quoted = false; closed = true; }
      } else if (char === delimiter) {
        if (row.length >= 2047) {
          errors.push({code:'TooManyColumns', message:'CSV has more than 2,048 columns. Split the file and retry.'});
          return {data:[],errors};
        }
        emitField();
      } else if (char === '\n' || char === '\r') {
        if (char === '\r' && text[i + 1] === '\n') i++;
        emitRow();
        endedRow = true;
        if (data.length === limit) break;
      } else if (char === '"' && !value && !closed) {
        quoted = true;
      } else if (closed || char === '"') {
        errors.push({ code: 'InvalidQuotes', message: 'Unexpected character after or inside an unescaped quote on row ' + (data.length + 1) + '.' });
        break;
      } else {
        value += char;
      }
    }
    if (quoted) errors.push({ code: 'MissingQuotes', message: 'Unclosed quoted field on row ' + (data.length + 1) + '.' });
    if (!endedRow && text.length) emitRow();
    return { data, errors };
  }

  function detect(text) {
    let best = ',';
    let score = 0;
    for (const candidate of [',', ';', '\t', '|']) {
      const { data, errors } = read(text, candidate, 12);
      const rows = data.filter((row) => row.some((value) => value.trim()));
      if (errors.length || !rows.length) continue;
      const widths = new Set(rows.map((row) => row.length));
      const width = rows[0].length;
      if (widths.size === 1 && width > 1 && width > score) { best = candidate; score = width; }
    }
    return best;
  }

  function parse(input, options = {}) {
    if (typeof input !== 'string') {
      input.text().then((text) => parse(text, options)).catch(options.error);
      return;
    }
    // File.text() replaces undecodable UTF-8 bytes. Do not silently lose characters in consent columns.
    const result = /[\u0000\uFFFD]/.test(input)
      ? {data:[], errors:[{code:'InvalidEncoding', message:'Check the file encoding. Save a clean UTF-8 CSV and retry.'}]}
      : read(input, options.delimiter || detect(input), options.preview, options.skipEmptyLines);
    options.complete?.(result);
    return result;
  }

  function unparse(rows, { delimiter = ',', newline = '\r\n', quotes = false } = {}) {
    return rows.map((row) => row.map((value) => {
      const text = String(value ?? '');
      return quotes || text.includes(delimiter) || /["\r\n]/.test(text)
        ? '"' + text.replaceAll('"', '""') + '"'
        : text;
    }).join(delimiter)).join(newline);
  }

  return { parse, unparse, WORKERS_SUPPORTED: false };
})();

// Named import avoids double-wrapped default exports in Netlify's CJS worker.
export { OfflineCSV as CSV };
export default OfflineCSV;
