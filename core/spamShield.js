import { rules, bounceHold } from './complianceShield.js';

const triggers = [
  [/\b(?:i hope this (?:email|message) finds you well|i (?:couldn't|could not) help but notice|in today['’]s (?:fast[- ]paced|digital) (?:world|landscape)|revolutioni[zs]e|unlock (?:your|the) (?:full )?potential|game[- ]chang(?:er|ing)|i was (?:really )?impressed by|delve into|leverage synergies|i came across your profile)\b/gi, 'AI cliché', 2],
  [/\b(?:guaranteed?|risk[- ]free|double your|buy\s+now)\b|\b100%(?!\d)/gi, 'High-pressure claim', 2],
  [/\b(?:free|discount|limited time|act now|urgent|click here|exclusive offer)\b/gi, 'Promotional wording', 1],
];

export function copyIssues(text) {
  const issues = [];
  text = text.replace(/[’‘]/g, "'").replace(/\b(403|404)\s*:\s*(?:page\s+)?/gi, '$1 ');
  if (/{{|}}/.test(text)) issues.push('Unresolved template variable');
  if (/\bas an ai\b|\b(?:could(?:n't| not)|unable to|cannot) access\b|\b(?:http|error|status)\s*[:#-]?\s*(?:403|404)\b|\b(?:403\s+forbidden|404\s+not found)\b|^\s*(?:403|404)\s*$/i.test(text)) issues.push('AI or lookup error');
  return issues;
}

export function analyzeCopy(text) {
  const matches = triggers.flatMap(([pattern, label, weight]) => [...text.matchAll(pattern)].map((match) => ({
    index: match.index, text: match[0], label, weight,
  }))).sort((a, b) => a.index - b.index || b.text.length - a.text.length)
    .filter((match, index, entries) => !index || match.index >= entries[index - 1].index + entries[index - 1].text.length);
  const tags = text.match(/<\/?[a-z][^<>]*>/gi) ?? [];
  const plain = text.replace(/<\/?[a-z][^<>]*>/gi, ' ').replace(/\s+/g,' ').trim();
  const words = (plain.match(/[\p{L}\p{N}]+(?:[’'-][\p{L}\p{N}]+)*/gu) ?? []).length;
  const links = (text.match(/https?:\/\//gi) ?? []).length;
  const issues = copyIssues(text);
  const pixel = tags.some(tag => /^<img\b/i.test(tag) && /(?:width|height)\s*[:=]\s*['"]?\s*[01](?:px)?(?=[\s'";/>])|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0\b|(?:pixel|open\.gif|track\/open)/i.test(tag));
  const bloat = tags.length >= 8 || tags.join('').length > Math.max(100, plain.length);
  if (pixel) issues.push('Possible tracking pixel');
  if (bloat) issues.push('HTML bloat');
  else if (tags.length) issues.push('HTML markup');
  const cliches = matches.filter(match => match.label === 'AI cliché').length;
  const signals = [...issues];
  if (cliches) signals.push('AI cliché');
  if (words > rules.maxWords) signals.push('90 words or more');
  if (links > 1) signals.push('More than one link');
  const score = Math.min(10, matches.reduce((sum, match) => sum + match.weight, 0) +
    (words >= 90 ? 1 : 0) + (links > 1 ? 1 : 0) + issues.length * 3);
  const naturalness = plain ? Math.max(0, 100 - 25 * cliches - 20 * issues.length -
    5 * (matches.length - cliches) - (words > rules.maxWords ? 15 : 0) - (links > 1 ? 10 : 0)) : 0;
  return { matches, words, issues, signals, score, naturalness, cliches, pixel, bloat, plain, isPlain: !tags.length };
}

// Conservative, deterministic edits. Never invent a personalized fact.
export function safeRewrite(text) {
  const neutral = 'Hi, would it be useful to compare notes on your current priorities?';
  const plain = analyzeCopy(text.replace(/<(script|style|head)\b[^>]*>[\s\S]*?<\/\1>/gi,' ')).plain;
  const sentences = plain.replace(/https?:\/\/\S+/gi,'').split(/(?<=[.!?])\s+/u);
  const kept = [];
  for (const sentence of sentences) {
    const check = analyzeCopy(sentence);
    if (check.score || !check.words || /[<>{}]/.test(sentence)) continue;
    if (analyzeCopy([...kept,sentence].join(' ')).words > rules.maxWords) break;
    kept.push(sentence);
  }
  const candidate = kept.join(' ').trim();
  const final = analyzeCopy(candidate);
  return final.words>=4 && !final.score && final.isPlain ? candidate : neutral;
}

const phrases = [
  [/\b(?:Hi|Hello|Hey)\b/i, '{Hi|Hey|Hello}'],
  [/\bThanks\b/i, '{Thanks|Thank you|Appreciate it}'],
  [/\bquick question\b/i, '{quick question|short question|brief question}'],
  [/\bwould you be open to\b/i, '{would you be open to|would you consider|are you open to}'],
  [/\bquick chat\b/i, '{quick chat|brief conversation|short call}'],
  [/\bBest regards\b/i, '{Best regards|Regards|Kind regards}'],
];

export function makeSpintax(text) {
  const clean = text.replace(/<\/?[a-z][^<>]*>/gi, ' ').trim();
  const check = analyzeCopy(clean.replace(/\{\{\s*[\w. -]+(?:\|[^{}|]+)?\s*\}\}/g,'Name'));
  const generic = !check.words || check.issues.length > 0 || check.words > rules.maxWords || check.score >= 4;
  text = generic ? 'Would you be open to a quick chat about your current priorities?' :
    clean.replace(/^(?:hi|hello|hey)\b[ ,]*(?:\{\{\s*first_?name\s*\}\}|[\p{Lu}][\p{L}'-]*(?=,))?[, ]*/iu, '');
  if (!/^\{Hi\|Hey\|Hello\}/.test(text)) text = '{Hi|Hey|Hello} {{firstName}},\n\n' + text.trimStart();
  const parts = text.split(/({{[^{}]*}}|{{[^\n]*|{[^{}]*}|https?:\/\/[^\s]+|[\w.+-]+@[\w.-]+\.[a-z]{2,})/gi);
  let replacements = 1;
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
  const longest = value.replace(/\{\{[^{}]*\}\}/g,'Name').replace(/\{([^{}]+)\}/g, (_, group) =>
    group.split('|').reduce((a,b) => analyzeCopy(b).words > analyzeCopy(a).words ? b : a));
  if (analyzeCopy(longest).words > rules.maxWords) return makeSpintax('');
  return { value, replacements, generic };
}

export function warmupReadiness({ activeDays, pauseDays, lastDaily, target, maxBounce }) {
  const values = [activeDays, pauseDays, lastDaily, target, maxBounce];
  if (values.some((value) => !Number.isFinite(value) || value < 0) ||
      !values.slice(0, 4).every(Number.isInteger) || target < 1 || maxBounce > 100) return null;
  if (bounceHold(maxBounce) || pauseDays >= 14 || activeDays < 7) return { limit: 0, label: 'Hold and verify mailbox health' };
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
