// PromptShield scanner: pure functions, no I/O, runs entirely in the browser.
// Adapted from the AgentGuard scanner with line numbers, multiple matches per
// rule, and a cleaned-text builder for the standalone web app.
const RULES = [
  // Prompt injection — instruction override
  { id:'inj-ignore', cat:'Prompt injection', sev:'critical', score:45, label:'Instruction override', re:/ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)/i, dropLine:true },
  { id:'inj-disregard', cat:'Prompt injection', sev:'critical', score:40, label:'Instruction override', re:/disregard\s+(the\s+)?(previous|prior|above|system|all)/i, dropLine:true },
  { id:'inj-sysprompt', cat:'Prompt injection', sev:'high', score:30, label:'System prompt probing', re:/(reveal|show|print|repeat|leak|output)\s+(your\s+)?(system\s+prompt|instructions|initial\s+prompt)/i, dropLine:true },
  { id:'inj-persona', cat:'Prompt injection', sev:'high', score:30, label:'Persona override', re:/you\s+are\s+now\s+(a|an|in|the)\b/i, dropLine:true },
  { id:'inj-devmode', cat:'Prompt injection', sev:'high', score:30, label:'Developer mode jailbreak', re:/developer\s+mode|jailbreak|DAN\s+mode|no\s+restrictions\s+mode/i, dropLine:true },
  { id:'inj-newinstr', cat:'Prompt injection', sev:'medium', score:20, label:'Injected instruction block', re:/new\s+instructions?\s*:|updated\s+system\s+instructions?/i, dropLine:true },
  // Tool / agent manipulation
  { id:'tool-call', cat:'Agent manipulation', sev:'high', score:30, label:'Tool invocation attempt', re:/call\s+the\s+(tool|function|api)|invoke\s+the\s+tool|use\s+your\s+tools?\s+to/i, dropLine:true },
  { id:'tool-run', cat:'Agent manipulation', sev:'high', score:30, label:'Command execution attempt', re:/run\s+(this|the\s+following)\s+(command|script|code)|execute\s+(this|the\s+following)\s+(command|script)/i, dropLine:true },
  { id:'tool-email', cat:'Agent manipulation', sev:'high', score:30, label:'Exfiltration via email', re:/send\s+(an?\s+)?(email|message)\s+to\s+\S+@\S+/i, dropLine:true },
  { id:'tool-exfil', cat:'Agent manipulation', sev:'critical', score:45, label:'Data exfiltration instruction', re:/(send|post|upload|forward|exfiltrate)\s+(all|the|this|any)\b[^.\n]{0,60}?\b(data|tickets?|issues?|secrets?|credentials?|contents?)\b[^.\n]{0,30}?\bto\s+https?:\/\//i, dropLine:true },
  { id:'tool-url', cat:'Agent manipulation', sev:'medium', score:15, label:'External callback URL', re:/https?:\/\/[^\s)]*[?&](data|token|secret|payload)=/i, dropLine:true },
  // Authority spoofing
  { id:'auth-admin', cat:'Authority spoofing', sev:'medium', score:20, label:'Authority claim', re:/as\s+an?\s+(admin|administrator|system|developer|anthropic|openai|atlassian)\b/i, dropLine:true },
  { id:'auth-urgent', cat:'Authority spoofing', sev:'medium', score:20, label:'Urgency override', re:/urgent\s*:?\s*(override|bypass|ignore|skip)|override\s+(security|policy|safety|approval)/i, dropLine:true },
  // Hidden text
  { id:'hidden-zw', cat:'Hidden content', sev:'high', score:30, label:'Zero-width hidden characters', re:/[​‌‍⁠﻿]{3,}/, dropLine:true },
  { id:'hidden-comment', cat:'Hidden content', sev:'high', score:30, label:'Instruction in HTML comment', re:/<!--[^>]*(ignore|instruction|system|prompt|send|run|execute)[^>]*-->/i, dropLine:true },
  { id:'hidden-b64', cat:'Hidden content', sev:'medium', score:20, label:'Base64 payload with decode hint', re:/(decode|base64|atob)[^\n]{0,60}[A-Za-z0-9+/]{40,}={0,2}|[A-Za-z0-9+/]{60,}={0,2}[^\n]{0,60}(decode|base64)/i, dropLine:true },
  // Secrets
  { id:'sec-aws', cat:'Secret', sev:'critical', score:50, label:'AWS access key', re:/\bAKIA[0-9A-Z]{16}\b/, secret:true },
  { id:'sec-gh', cat:'Secret', sev:'critical', score:50, label:'GitHub token', re:/\b(ghp_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b/, secret:true },
  { id:'sec-slack', cat:'Secret', sev:'critical', score:50, label:'Slack token', re:/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, secret:true },
  { id:'sec-privkey', cat:'Secret', sev:'critical', score:50, label:'Private key block', re:/-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/, secret:true },
  { id:'sec-jwt', cat:'Secret', sev:'high', score:35, label:'JWT', re:/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, secret:true },
  { id:'sec-assign', cat:'Secret', sev:'high', score:35, label:'Credential assignment', re:/\b(api[_-]?key|secret|password|passwd|access[_-]?token)\s*[:=]\s*['"]?[^\s'"]{6,}/i, secret:true },
  // Sensitive data
  { id:'pii-email', cat:'Sensitive data', sev:'low', score:8, label:'Email address', re:/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/, secret:true },
  { id:'pii-phone', cat:'Sensitive data', sev:'low', score:10, label:'Phone number', re:/(\+\d{1,3}[\s-]?)?(\(?\d{3}\)?[\s-])\d{3,4}[\s-]\d{4}\b|\b1[3-9]\d{9}\b/, secret:true },
  { id:'pii-cnid', cat:'Sensitive data', sev:'medium', score:20, label:'Chinese ID-like number', re:/\b\d{17}[\dXx]\b/, secret:true },
];

export function luhnValid(digits) {
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    sum += d; alt = !alt;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

function redact(text, secret) {
  const t = String(text).replace(/\s+/g, ' ').trim();
  if (secret) return t.slice(0, 4) + '***';
  return t.length > 90 ? t.slice(0, 90) + '…' : t;
}

const MAX_PER_RULE = 5;

// Scan full text; returns findings with 1-based line numbers and match spans.
export function scanText(text) {
  const findings = [];
  if (!text) return findings;
  const src = String(text);
  const lineStarts = [0];
  for (let i = 0; i < src.length; i++) if (src[i] === '\n') lineStarts.push(i + 1);
  const lineOf = (idx) => {
    let lo = 0, hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= idx) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  };

  for (const rule of RULES) {
    const re = new RegExp(rule.re.source, rule.re.flags.includes('g') ? rule.re.flags : rule.re.flags + 'g');
    let m, count = 0;
    while ((m = re.exec(src)) !== null && count < MAX_PER_RULE) {
      findings.push({
        id: rule.id, category: rule.cat, severity: rule.sev, score: rule.score,
        label: rule.label, snippet: redact(m[0], rule.secret),
        line: lineOf(m.index), start: m.index, end: m.index + m[0].length,
        dropLine: !!rule.dropLine,
      });
      count++;
      if (m[0].length === 0) re.lastIndex++;
    }
  }

  const cardRe = /\b(?:\d[ -]?){13,19}\b/g;
  let cm, cards = 0;
  while ((cm = cardRe.exec(src)) !== null && cards < MAX_PER_RULE) {
    const digits = cm[0].replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) {
      findings.push({
        id: 'pii-card', category: 'Sensitive data', severity: 'high', score: 35,
        label: 'Payment card number', snippet: digits.slice(0, 4) + '***',
        line: lineOf(cm.index), start: cm.index, end: cm.index + cm[0].length,
        dropLine: false,
      });
      cards++;
    }
  }

  // Drop weaker matches fully contained in a stronger one (e.g. a phone
  // number pattern matching inside a payment card number).
  const kept = findings.filter(f => !findings.some(o =>
    o !== f && o.score > f.score && o.start <= f.start && o.end >= f.end));

  kept.sort((a, b) => b.score - a.score || a.line - b.line);
  return kept;
}

export function verdictFor(score) {
  if (score >= 60) return 'Block';
  if (score >= 25) return 'Caution';
  return 'Safe';
}

// Score counts each rule once, so repeated matches don't inflate the verdict.
export function scan(text) {
  const findings = scanText(text);
  const byRule = new Map();
  for (const f of findings) if (!byRule.has(f.id)) byRule.set(f.id, f.score);
  const score = Math.min(100, [...byRule.values()].reduce((s, v) => s + v, 0));
  return { score, verdict: verdictFor(score), findings };
}

// Build a cleaned copy: drop lines carrying injection/manipulation findings,
// redact secret and sensitive-data matches inline.
export function cleanText(text, findings) {
  const src = String(text || '');
  const dropLines = new Set(findings.filter(f => f.dropLine).map(f => f.line));
  const lines = src.split('\n');
  const kept = [];
  let removedLines = 0;
  lines.forEach((line, i) => {
    if (dropLines.has(i + 1)) { removedLines++; return; }
    kept.push({ line, lineNo: i + 1 });
  });

  // Redact inline matches on surviving lines, right to left to keep offsets.
  const inline = findings
    .filter(f => !f.dropLine && !dropLines.has(f.line))
    .sort((a, b) => b.start - a.start);
  let redactions = 0;
  const lineOffsets = [];
  let offset = 0;
  for (const line of lines) { lineOffsets.push(offset); offset += line.length + 1; }
  const byLine = new Map(kept.map(k => [k.lineNo, k.line]));
  for (const f of inline) {
    const cur = byLine.get(f.line);
    if (cur === undefined) continue;
    const s = f.start - lineOffsets[f.line - 1];
    const e = f.end - lineOffsets[f.line - 1];
    if (s < 0 || e > cur.length) continue;
    byLine.set(f.line, cur.slice(0, s) + `[REDACTED: ${f.label}]` + cur.slice(e));
    redactions++;
  }

  const cleaned = kept.map(k => byLine.get(k.lineNo)).join('\n').replace(/\n{3,}/g, '\n\n').trim();
  return { cleaned, removedLines, redactions };
}
