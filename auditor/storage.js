export const ledgerKey = 'cyberlead:impact:v3';

function quota(error) {
  return ['QuotaExceededError', 'NS_ERROR_DOM_QUOTA_REACHED'].includes(error?.name) ||
    [22, 1014].includes(error?.code);
}

// Only the audit ledger is disposable. Never evict profiles, blocklists, hashes,
// baselines or other applications' keys. Callers handle a final failure explicitly.
export function saveLocal(key, value, storage = localStorage) {
  try {
    storage.setItem(key, value);
    return;
  } catch (error) {
    if (!quota(error)) throw error;
    const previous = storage.getItem(ledgerKey);
    const ledger = JSON.parse(key === ledgerKey ? value : previous);
    if (!ledger?.audits || !ledger.domains) throw error;
    const ids = Object.keys(ledger.audits).sort((a,b) =>
      (ledger.audits[a].updatedAt || 0) - (ledger.audits[b].updatedAt || 0));
    // Older ledgers have no timestamp. Stable sort preserves insertion order.
    const keep = key === ledgerKey ? 1 : 0;
    let changed = false;
    for (let i = 0, batch = 1; i < ids.length - keep; batch *= 2) {
      const end = Math.min(i + batch, ids.length - keep);
      for (; i < end; i++) {
        const item = ledger.audits[ids[i]];
        ledger.archived ??= { credits: 0, dollars: 0, hard: 0 };
        for (const field of ['credits','dollars','hard']) ledger.archived[field] += item[field] || 0;
        delete ledger.audits[ids[i]];
      }
      const compact = JSON.stringify(ledger);
      try {
        storage.setItem(ledgerKey, compact);
        changed = true;
        if (key !== ledgerKey) storage.setItem(key, value);
        globalThis.dispatchEvent?.(new Event('cyberlead:rotated'));
        return;
      } catch (retry) {
        if (!quota(retry)) throw retry;
      }
    }
    // An oversized snapshot should not destroy history if it still cannot fit.
    if (changed && previous !== null) storage.setItem(ledgerKey, previous);
    throw error;
  }
}
