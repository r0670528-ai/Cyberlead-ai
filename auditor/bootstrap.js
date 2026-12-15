import * as Audit from '../core/auditorEngine.js';
import * as SpamShield from '../core/spamShield.js';

const blockKey = 'cyberlead:agency-blocklist:v25';
let blocklist = [];
let loadError = false;
try {
  const saved = JSON.parse(localStorage.getItem(blockKey) ?? '[]');
  if (!Array.isArray(saved) || saved.some((value) => typeof value !== 'string')) throw new Error('Invalid blocklist');
  blocklist = saved;
} catch { loadError = true; }

Object.assign(globalThis, {
  Audit, OfflineCSV: Audit.CSV, SpamShield, estimateClay: Audit.estimateClay,
  AgencySettings: {
    blocklist, loadError,
    save(tokens) {
      localStorage.setItem(blockKey, JSON.stringify(tokens));
      this.blocklist = tokens;
      this.loadError = false;
    },
  },
});

for (const source of ['/qa.js', '/app.js', '/workspace.js', '/auditor/v25.js', '/auditor/shell.js']) {
  await new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = source;
    script.onload = resolve;
    script.onerror = reject;
    document.head.append(script);
  });
}
