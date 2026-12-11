const triggers = [
  [/\b(?:guaranteed?|risk[- ]free|double your|buy\s+now)\b|\b100%(?!\d)/gi, 'High-pressure claim', 2],
  [/\b(?:free|discount|limited time|act now|urgent|click here|exclusive offer)\b/gi, 'Promotional wording', 1],
];

export function copyIssues(text) {
  const issues = [];
  if (/{{|}}/.test(text)) issues.push('Unresolved template variable');
  if (/\bas an ai\b|\b(?:could(?:n't| not)|unable to|cannot) access\b|\b(?:http|error|status)\s*[:#-]?\s*(?:403|404)\b|\b(?:403\s+forbidden|404\s+not found)\b|^\s*(?:403|404)\s*$/i.test(text)) issues.push('AI or lookup error');
  return issues;
}

export function analyzeCopy(text) {
  const matches = triggers.flatMap(([pattern, label, weight]) => [...text.matchAll(pattern)].map((match) => ({
    index: match.index, text: match[0], label, weight,
  }))).sort((a, b) => a.index - b.index || b.text.length - a.text.length)
    .filter((match, index, entries) => !index || match.index >= entries[index - 1].index + entries[index - 1].text.length);
  const words = (text.match(/[\p{L}\p{N}]+(?:[’'-][\p{L}\p{N}]+)*/gu) ?? []).length;
  const links = (text.match(/https?:\/\//gi) ?? []).length;
  const issues = copyIssues(text);
  const signals = [...issues];
  if (words >= 90) signals.push('90 words or more');
  if (links > 1) signals.push('More than one link');
  const score = Math.min(10, matches.reduce((sum, match) => sum + match.weight, 0) +
    (words >= 90 ? 1 : 0) + (links > 1 ? 1 : 0) + issues.length * 3);
  return { matches, words, issues, signals, score };
}

const phrases = [
  [/\bHi\b/i, '{Hi|Hello|Hey}'],
  [/\bThanks\b/i, '{Thanks|Thank you|Appreciate it}'],
  [/\bquick question\b/i, '{quick question|short question|brief question}'],
  [/\bwould you be open to\b/i, '{would you be open to|would you consider|are you open to}'],
  [/\bquick chat\b/i, '{quick chat|brief conversation|short call}'],
  [/\bBest regards\b/i, '{Best regards|Regards|Kind regards}'],
];

export function makeSpintax(text) {
  const parts = text.split(/({{[^{}]*}}|{{[^\n]*|{[^{}]*}|https?:\/\/[^\s]+|[\w.+-]+@[\w.-]+\.[a-z]{2,})/gi);
  let replacements = 0;
  const value = parts.map((part, index) => {
    if (index % 2) return part;
    for (const [pattern, options] of phrases) {
      part = part.replace(pattern, () => {
        replacements++;
        return options;
      });
    }
    return part;
  }).join('');
  return { value, replacements };
}

export function warmupReadiness({ activeDays, pauseDays, lastDaily, target, maxBounce }) {
  const values = [activeDays, pauseDays, lastDaily, target, maxBounce];
  if (values.some((value) => !Number.isFinite(value) || value < 0) ||
      !values.slice(0, 4).every(Number.isInteger) || target < 1 || maxBounce > 100) return null;
  if (maxBounce >= 3 || pauseDays >= 14 || activeDays < 7) return { limit: 0, label: 'Hold and verify mailbox health' };
  const ageCeiling = activeDays < 14 ? 10 : activeDays < 21 ? 20 : 30;
  const continuity = pauseDays >= 7 ? 0.35 : pauseDays >= 3 ? 0.6 : pauseDays >= 1 ? 0.85 : 1;
  const reference = lastDaily > 0 ? Math.floor(lastDaily * (pauseDays ? continuity : 1.2)) : 5;
  const limit = Math.max(0, Math.min(target, Math.floor(ageCeiling * continuity), reference));
  return { limit, label: limit >= target ? 'Target within pilot guidance' : 'Reduce volume and run a pilot' };
}

export function launchReadiness({ ready, dns, copy, warmup, target, seeds }) {
  const checks = [
    { label: 'Ready contacts available', pass: ready > 0 },
    { label: 'MX and sender policies pass', pass: dns?.verdict === 'ok' },
    { label: 'Copy risk under 4/10 and under 90 words', pass: Boolean(copy?.words && copy.score < 4 && copy.words < 90 && !copy.issues.length) },
    { label: 'Warmup guidance covers the requested volume', pass: Boolean(warmup?.limit && warmup.limit >= target) },
    { label: 'Gmail, Outlook and Yandex seed messages reached Inbox', pass: seeds.length === 3 && seeds.every((seed) => seed === 'inbox') },
  ];
  return { checks, approved: checks.every(({ pass }) => pass) };
}
