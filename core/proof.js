import { breakdown, bounceWeight, flightScore } from './complianceShield.js';

// Never interpolate source strings into a client file. Only the initial, validated
// host and a normalized job category cross the masking boundary.
function mask(row) {
  const initial = row.data.email[0]?.toLowerCase();
  const host = /^[a-z0-9.-]+$/.test(row.emailDomain) ? row.emailDomain : 'hidden';
  const role = /\b(vp|director|head|chief|manager|lead)\b(?: of)?\s+(sales|marketing|engineering|operations|business development|revenue|growth|product|finance|technology)\b/i.exec(row.data.title)
    || /\b(ceo|cto|cro|coo|owner|founder|president|partner)\b/i.exec(row.data.title);
  const title = role ? role[0].replace(/\s+/g,' ').slice(0,40) : 'Contact';
  return (/^[a-z0-9]$/.test(initial) ? initial : '') + '***@' + host + ' · ' + title;
}

export function flight({id, date, total, selected, platform, sample, hold}) {
  const score = flightScore(selected.length, total);
  const risk = selected.length ? selected.reduce((sum,row) => sum + bounceWeight(row), 0) / selected.length : null;
  const status = hold ? 'HOLD' : !selected.length ? 'NO ELIGIBLE LEADS' : 'PRE-FLIGHT CHECKED';
  return {
    id, date, score, total, count: selected.length, risk, platform, status, sample,
    routes: breakdown(selected), examples: selected.slice(0, 5).map(mask),
    canApprove: !hold && selected.length > 0,
  };
}

export function passLines(card, { bot = false } = {}) {
  return [
    'CyberLead Flight Pass' + (card.sample ? ' · DEMO' : ''),
    card.id + '   /   ' + card.date + ' UTC',
    card.status + '   /   ' + card.platform,
    'Flight Score ' + card.score + '/100   ·   ' + card.count + ' of ' + card.total + ' routed',
    'Modeled bounce risk ' + (card.risk === null ? '—' : card.risk.toFixed(2) + '%'),
    ...Object.entries(card.routes).map(([name,n]) => name.padEnd(24) + n),
    ...(bot ? ['Pre-flight only · Delivery is unconfirmed'] :
      ['Verified by CyberLead AI', 'Local audit only · Delivery is unconfirmed']),
  ];
}
// Self-contained so the same receipt formatter works offline in the exported document.
export function approvalReceipt(summary, approver, timestamp) {
  const name = approver.trim().replace(/[\r\n]/g, ' ').slice(0, 80);
  return name ? summary + '\nApproved by ' + name + ' on ' + timestamp : '';
}

const escape = text => String(text).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
export function cardHTML(card, proof = false) {
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2,'0')).join('');
  const title = proof ? 'Client Safe-Proof Preview' : 'CyberLead Flight Pass';
  const body = passLines(card).map((line,i) => i === 0 ? '<h1>' + escape(line) + '</h1>' :
    '<p>' + escape(line) + '</p>').join('');
  const approval = proof && card.canApprove ? `
    <label>Approver name<input required maxlength="80" autocomplete="off"></label>
    <button id="approve">Approve Campaign Launch ✅</button>
    <p role="status">Approval generates a local receipt. Return it to the agency to share your decision.</p>
    <script nonce="${nonce}">
    const formatReceipt = ${approvalReceipt.toString()};
    document.querySelector('button').onclick = () => {
      const field = document.querySelector('input');
      const receipt = formatReceipt(document.querySelector('article').innerText, field.value, new Date().toISOString());
      if (!receipt) { field.focus(); return; }
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([receipt], {type:'text/plain;charset=utf-8'}));
      a.download = '${card.id.replace(/[^A-Z0-9-]/g,'')}-approval.txt';
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      document.querySelector('[role=status]').textContent = 'Approved locally. Return the downloaded receipt to the agency.';
    };
    </script>` : '';
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'">
  <title>${title}</title><style nonce="${nonce}">
  *{box-sizing:border-box}body{margin:0 auto;padding:24px 12px;max-width:620px;background:#0d1117;color:#e6edf3;font:14px/1.5 ui-monospace,Consolas,monospace}
  main{padding:clamp(16px,5vw,32px);border:1px solid #30363d;background:#161b22;border-radius:9px}
  h1{font:650 24px system-ui;margin-top:0}h2{font:600 16px system-ui}p{white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0}
  article p:nth-of-type(4),article p:nth-of-type(8){border-bottom:1px dashed #46515e;padding-bottom:15px;margin-bottom:15px}
  article p:nth-of-type(9){color:#62d591}article p:nth-of-type(10),[role=status]{color:#aab7c5;font-size:12px}
  button,input{padding:12px;width:100%;margin:8px 0;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:inherit;font:inherit}
  button{font-weight:bold;cursor:pointer;background:#f59e0b;color:#0d1117}label{display:block;margin-top:24px}
  </style><main><article>${body}${proof ? '<h2>Masked sample · ' + card.count + ' eligible leads</h2>' +
    card.examples.map(line=>'<p>'+escape(line)+'</p>').join('') : ''}</article>${approval}</main></html>`;
}

export function drawPass(ctx, card) {
  ctx.fillStyle = '#0D1117';
  ctx.fillRect(0,0,1200,820);
  ctx.fillStyle = '#161B22';
  ctx.fillRect(32,32,1136,756);
  ctx.strokeStyle = '#46515e';
  ctx.lineWidth = 2;
  ctx.strokeRect(32,32,1136,756);
  ctx.setLineDash([12,10]);
  for (const y of [347,598]) {
    ctx.beginPath(); ctx.moveTo(80,y); ctx.lineTo(1120,y); ctx.stroke();
  }
  passLines(card).forEach((line,i) => {
    ctx.fillStyle = i === 9 ? '#62d591' : [1,10].includes(i) ? '#9da9b7' : '#e6edf3';
    ctx.font = i === 0 ? 'bold 46px Inter, sans-serif' : '30px "JetBrains Mono", monospace';
    ctx.fillText(line, 80, 107 + 53*i + (i>4?36:0) + (i>8?50:0), 1040);
  });
}
