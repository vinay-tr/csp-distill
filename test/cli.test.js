import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const path = (p) => fileURLToPath(new URL(p, import.meta.url));
const cli = (args, input) => spawnSync(process.execPath, [path('../bin/csp-distill.js'), ...args], { encoding: 'utf8', input });
const reports = path('./fixtures/reports.ndjson');
const html = path('./fixtures/cart.html');

const EXPECTED = "Content-Security-Policy-Report-Only: default-src 'self'; " +
  "script-src 'self' 'report-sample' https://js.payments.example 'sha256-HASH'; " +
  "style-src 'self' 'report-sample' 'sha256-HASH'; report-uri /csp-report.php; " +
  "img-src 'self' data: https://img.cdn.example; connect-src 'self' https://api.payments.example; " +
  "font-src 'self' https://fonts.cdn.example; frame-src 'self' https://js.payments.example\n";

test('fixture log to draft header', () => {
  const r = cli(['--html', html, '--format', 'header', reports]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.replace(/sha256-[A-Za-z0-9+/]{43}=/g, 'sha256-HASH'), EXPECTED);
});

test('stdin and file give the same result; json is parseable', () => {
  const a = cli(['--format', 'json', reports]);
  const b = cli(['--format', 'json'], readFileSync(reports, 'utf8'));
  assert.equal(a.stdout, b.stdout);
  const j = JSON.parse(a.stdout);
  assert.deepEqual(j.counts, { lines: 41, violations: 40, malformed: 1, other: 1 });
  assert.deepEqual(j.dropped, { 'browser extension': 10, 'document is not http(s)': 1 });
});

test('--enforce changes the header name', () => {
  assert.match(cli(['--enforce', '--format', 'header', reports]).stdout, /^Content-Security-Policy: /);
});

test('README demo output is what the tool prints', () => {
  const readme = readFileSync(path('../README.md'), 'utf8');
  assert.ok(readme.includes(cli(['--html', html, reports]).stdout.trim()));
});

test('warns only about --html files without a reported inline block match', () => {
  const unmatched = path('./fixtures/unmatched.html');
  const args = ['--html', html, '--html', unmatched];
  const r = cli([...args, '--format', 'json', reports]);
  assert.equal(r.status, 0, r.stderr);
  const result = JSON.parse(r.stdout);
  assert.deepEqual(result.warnings.filter((warning) => warning.includes('--html file')),
    [`--html file ${unmatched}: no reported inline blocks matched`]);
  const text = cli([...args, reports]);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /unmatched\.html: no reported inline blocks matched/);
  assert.equal(cli([...args, '--format', 'header', reports]).stdout,
    cli(['--html', html, '--format', 'header', reports]).stdout);
});

test('exit codes', () => {
  assert.equal(cli(['--help']).status, 0);
  assert.equal(cli([], '{"a":1}\n').status, 1);
  assert.equal(cli(['/does/not/exist.ndjson']).status, 1);
  assert.equal(cli(['--nope']).status, 2);
  assert.equal(cli(['--min', '0', reports]).status, 2);
  assert.equal(cli(['--format', 'xml', reports]).status, 2);
});
