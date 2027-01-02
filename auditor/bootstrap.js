import { saveLocal } from './storage.js';
import * as Router from '../core/platformAdapter.js';
import * as Shield from '../core/complianceShield.js';
import * as Proof from '../core/proof.js';
import * as Audit from '../core/auditorEngine.js';
import * as SpamShield from '../core/spamShield.js';
import { companion } from './companion.js';

const blockKey = 'cyberlead:agency-blocklist:v25';
let blocklist = [];
let loadError = false;
try {
  const saved = JSON.parse(localStorage.getItem(blockKey) ?? '[]');
  if (!Array.isArray(saved) || saved.some((value) => typeof value !== 'string')) throw new Error('Invalid blocklist');
  blocklist = Audit.blocklistEntries(saved.join('\n'));
} catch { loadError = true; }

Object.assign(globalThis, {
  saveLocal,
  Audit, Router, Shield, Proof, companion, OfflineCSV: Audit.CSV, SpamShield, estimateClay: Audit.estimateClay,
  AgencySettings: {
    blocklist, loadError,
    save(tokens) {
      saveLocal(blockKey, JSON.stringify(tokens));
      this.blocklist = tokens;
      this.loadError = false;
    },
  },
});

// The initial document can paint before the import and export guards exist.
// Keep the workspace unavailable until the complete chain has loaded.
const workspace = document.getElementById('workspace');
const label = document.getElementById('drop-label');
try {
  for (const source of ['/qa.js', '/app.js', '/workspace.js', '/auditor/v25.js', '/auditor/shell.js', '/auditor/pro.js']) {
    await new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = source;
      script.onload = resolve;
      script.onerror = reject;
      document.head.append(script);
    });
  }
  label.textContent = 'Drop your lead CSV here';
  for (const id of ['choose','sample']) document.getElementById(id).disabled = false;
  workspace.inert = false;
} catch {
  const notice = document.createElement('p');
  notice.setAttribute('role','alert');
  notice.textContent = 'The auditor could not load. Check your connection and reload the page.';
  workspace.before(notice);
  label.textContent = 'CSV import unavailable';
} finally {
  workspace.removeAttribute('aria-busy');
}
