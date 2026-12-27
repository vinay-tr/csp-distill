import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const path = (p) => fileURLToPath(new URL(p, import.meta.url));
const cli = (args, input) => spawnSync(process.execPath, [path('../bin/csp-distill.js'), ...args], { encoding: 'utf8', input });
const reports = path('./fixtures/reports.ndjson');
const html = path('./fixtures/cart.html');
const newline = String.fromCharCode(10);

const EXPECTED = [
  "Content-Security-Policy-Report-Only: default-src 'self'; ",
  "script-src 'self' 'report-sample' https://js.payments.example 'sha256-HASH'; ",
  "style-src 'self' 'report-sample' 'sha256-HASH'; report-uri /csp-report.php; ",
  "img-src 'self' data: https://img.cdn.example; connect-src 'self' https://api.payments.example; ",
  "font-src 'self' https://fonts.cdn.example; frame-src 'self' https://js.payments.example",
].join('') + newline;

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

test('named files accept a pretty-printed JSON array', () => {
  const pretty = path('./fixtures/.tmp-pretty.json');
  const values = readFileSync(reports, 'utf8').trim().split(newline).slice(0, 2).map((line) => JSON.parse(line));
  writeFileSync(pretty, JSON.stringify(values, null, 2));
  try {
    const expected = cli(['--format', 'header'], values.map((value) => JSON.stringify(value)).join(newline) + newline);
    const actual = cli(['--format', 'header', pretty]);
    assert.equal(actual.status, 0, actual.stderr);
    assert.equal(actual.stdout, expected.stdout);
    writeFileSync(pretty, '{' + newline + '  "csp-report":' + newline);
    assert.equal(cli([pretty]).status, 1);
  } finally {
    unlinkSync(pretty);
  }
});

test('--enforce changes the header name', () => {
  assert.match(cli(['--enforce', '--format', 'header', reports]).stdout, /^Content-Security-Policy: /);
});

test('README demo output is what the tool prints', () => {
  const readme = readFileSync(path('../README.md'), 'utf8');
  assert.ok(readme.includes(cli(['--html', html, reports]).stdout.trim()));
});

test('exit codes', () => {
  assert.equal(cli(['--help']).status, 0);
  assert.equal(cli([], '{"a":1}' + newline).status, 1);
  assert.equal(cli(['/does/not/exist.ndjson']).status, 1);
  assert.equal(cli(['--nope']).status, 2);
  assert.equal(cli(['--min', '0', reports]).status, 2);
  assert.equal(cli(['--format', 'xml', reports]).status, 2);
});
