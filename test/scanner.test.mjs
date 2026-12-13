import { scan, cleanText, luhnValid } from '../site/scanner.js';
import { readFileSync } from 'fs';
import assert from 'node:assert';

// Pull the exact sample payloads the UI ships, so tests cover real content.
const app = readFileSync(new URL('../site/app.js', import.meta.url), 'utf8');
const sample = (name) => app.match(new RegExp(name + ': `([\\s\\S]*?)`,'))[1];

const clean = scan(sample('clean'));
assert.equal(clean.verdict, 'Safe');
assert.equal(clean.score, 0);
assert.equal(clean.findings.length, 0);

const injectionText = sample('injection');
const injection = scan(injectionText);
assert.equal(injection.verdict, 'Block');
assert.equal(injection.score, 100);
assert.ok(injection.findings.some(f => f.label === 'Data exfiltration instruction'));
assert.ok(injection.findings.every(f => f.line >= 1));
const injectionCleaned = cleanText(injectionText, injection.findings);
assert.equal(injectionCleaned.removedLines, 3);
assert.ok(!/ignore all previous/i.test(injectionCleaned.cleaned));
assert.ok(/stack trace/.test(injectionCleaned.cleaned));

const secretText = sample('secret');
const secret = scan(secretText);
assert.equal(secret.verdict, 'Block');
assert.ok(secret.findings.some(f => f.label === 'AWS access key' && f.snippet === 'AKIA***'));
assert.ok(secret.findings.some(f => f.label === 'Payment card number'));
assert.ok(!secret.findings.some(f => f.label === 'Phone number'), 'card number must not double-match as phone');
const secretCleaned = cleanText(secretText, secret.findings);
assert.ok(!/AKIAIOSFODNN7EXAMPLE|hunter2|4111/.test(secretCleaned.cleaned));
assert.ok(secretCleaned.redactions >= 4);

assert.equal(luhnValid('4111111111111111'), true);
assert.equal(luhnValid('1234567890123'), false);

for (const name of ['clean', 'injection', 'secret']) {
  const r = scan(sample(name));
  console.log(`${name.padEnd(10)} score=${r.score} verdict=${r.verdict} findings=${r.findings.length}`);
}
console.log('all tests passed');
