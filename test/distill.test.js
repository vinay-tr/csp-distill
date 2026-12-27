import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { Distiller } from '../src/distill.js';
import { classify } from '../src/classify.js';
import { inlineBlocks } from '../src/inline.js';
import { parsePolicy, formatPolicy } from '../src/policy.js';
import { renderText } from '../src/render.js';

const report = (directive, blocked, extra = {}) =>
  JSON.stringify({ 'csp-report': { 'document-uri': 'https://a.test/', 'effective-directive': directive, 'blocked-uri': blocked, ...extra } });
const run = (lines, options) => {
  const d = new Distiller(options);
  for (const l of lines) d.line(l);
  return d.result();
};
const hash = (s) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;
const v = (directive, blocked, extra = {}) => ({ directive, blocked, document: 'https://a.test/', source: '', sample: '', policy: '', ...extra });

test('reads report-uri, report-to arrays, single reports and unwrapped bodies', () => {
  const r = run([
    report('img-src', 'https://x.test/1'),
    JSON.stringify([{ type: 'csp-violation', body: { documentURL: 'https://a.test/', effectiveDirective: 'img-src', blockedURL: 'https://x.test/2' } }]),
    JSON.stringify({ type: 'csp-violation', body: { documentURL: 'https://a.test/', effectiveDirective: 'img-src', blockedURL: 'https://x.test/3' } }),
    JSON.stringify({ 'document-uri': 'https://a.test/', 'violated-directive': "img-src 'self'", 'blocked-uri': 'https://x.test/4' }),
  ]);
  assert.equal(r.counts.violations, 4);
  assert.equal(r.added.length, 1);
  assert.equal(r.added[0].count, 4);
});

test('survives junk lines and counts them', () => {
  const r = run(['{oops', '', 'null', '42', '"x"', '[null]', '{"csp-report":null}', '{"csp-report":{"blocked-uri":7}}', report('img-src', 'https://x.test/')]);
  assert.equal(r.counts.malformed, 1);
  assert.deepEqual(r.malformedLines, [1]);
  assert.equal(r.counts.other, 6);
  assert.equal(r.counts.violations, 1);
});

test('drops extension noise in blocked-uri, source-file and document, bare or as a URL', () => {
  for (const scheme of ['chrome-extension', 'moz-extension', 'safari-extension', 'safari-web-extension']) {
    assert.equal(classify(v('script-src', scheme)).action, 'drop');
    assert.equal(classify(v('script-src', `${scheme}://id/x.js`)).action, 'drop');
    assert.equal(classify(v('script-src', 'inline', { source: `${scheme}://id/x.js` })).action, 'drop');
    assert.equal(classify(v('img-src', 'https://x.test/', { document: `${scheme}://id/` })).action, 'drop');
  }
  assert.equal(classify(v('script-src', 'https://chrome-extension.test/')).action, 'add');
});

test('data: and blob: are added only where they are ordinary', () => {
  assert.deepEqual(classify(v('img-src', 'data')), { action: 'add', source: 'data:' });
  assert.deepEqual(classify(v('worker-src', 'blob:https://a.test/uuid')), { action: 'add', source: 'blob:' });
  assert.equal(classify(v('script-src-elem', 'data')).action, 'review');
  assert.equal(classify(v('script-src-elem', 'blob')).action, 'review');
});

test("same-origin becomes 'self', ports and schemes are kept", () => {
  assert.equal(classify(v('img-src', 'https://a.test/i.png')).source, "'self'");
  assert.equal(classify(v('img-src', 'https://a.test:8443/i.png')).source, 'https://a.test:8443');
  assert.equal(classify(v('connect-src', 'wss://ws.test/live')).source, 'wss://ws.test');
});

test('hostile hosts cannot inject into the policy', () => {
  for (const bad of ['https://*/', 'https://a;script-src/', "https://'unsafe-inline'/", 'https://a,b/', 'https://[::1]/', 'https://10.0.0.1/']) {
    assert.equal(classify(v('img-src', bad)).action, 'review', bad);
  }
});

test('eval, frame-ancestors and base-uri never change the draft', () => {
  const r = run([report('script-src', 'eval'), report('script-src', 'wasm-eval'), report('frame-ancestors', 'https://x.test/'), report('base-uri', 'inline')], { base: "default-src 'self'" });
  assert.equal(r.policy, "default-src 'self'");
  assert.equal(r.review.length, 4);
});

test('a new directive inherits what the fallback already allowed', () => {
  const r = run([report('img-src', 'https://x.test/')], { base: "default-src 'self' https://cdn.test 'unsafe-inline'" });
  assert.equal(r.policy, "default-src 'self' https://cdn.test 'unsafe-inline'; img-src 'self' https://cdn.test https://x.test");
});

test('worker-src copies child-src before script-src', () => {
  const r = run([report('worker-src', 'blob')], { base: "script-src 'self'; child-src https://c.test" });
  assert.match(r.policy, /worker-src https:\/\/c\.test blob:$/);
});

test("'none' is replaced, not kept beside a source", () => {
  assert.equal(run([report('img-src', 'https://x.test/')], { base: "img-src 'none'" }).policy, 'img-src https://x.test');
});

test('-elem additions go to script-src unless the base has script-src-elem', () => {
  const line = [report('script-src-elem', 'https://x.test/')];
  assert.equal(run(line, { base: "script-src 'self'" }).policy, "script-src 'self' https://x.test");
  assert.equal(run(line, { base: "script-src 'self'; script-src-elem 'self'" }).policy, "script-src 'self'; script-src-elem 'self' https://x.test");
});

test("hosts are not added under 'strict-dynamic'", () => {
  const r = run([report('script-src-elem', 'https://x.test/')], { base: "script-src 'strict-dynamic' 'nonce-abc'" });
  assert.equal(r.policy, "script-src 'strict-dynamic' 'nonce-{RANDOM}'");
  assert.match(r.review[0].reason, /strict-dynamic/);
});

test('nonces from reports are never copied and do not split the policy count', () => {
  const r = run(['abc', 'def'].map((n) => report('img-src', 'https://x.test/', { 'original-policy': `script-src 'nonce-${n}'` })));
  assert.doesNotMatch(r.policy, /abc|def/);
  assert.ok(r.warnings.some((w) => w.includes('{RANDOM}')));
  assert.ok(!r.warnings.some((w) => w.includes('different policies')));
});

test('starts from the most common original-policy and says so when they differ', () => {
  const p = (s) => report('img-src', 'https://x.test/', { 'original-policy': s });
  const r = run([p("img-src 'self'"), p("img-src 'self'"), p('img-src https://evil.test')]);
  assert.equal(r.base.policy, "img-src 'self'");
  assert.ok(r.warnings.some((w) => w.includes('2 different policies')));
});

test('a source the base already allows is explained, not added twice', () => {
  const r = run([report('img-src', 'https://x.test/')], { base: 'img-src https://x.test' });
  assert.equal(r.added.length, 0);
  assert.match(r.review[0].reason, /redirect/);
});

test('--site and --min hold back untrusted or rare reports', () => {
  const lines = [report('img-src', 'https://x.test/'), report('img-src', 'https://evil.test/', { 'document-uri': 'https://nota.test/' })];
  assert.equal(run(lines, { sites: ['a.test'] }).dropped['outside --site'], 1);
  assert.equal(run(lines, { sites: ['*.a.test'] }).dropped['outside --site'], 2);
  assert.equal(run(lines, { min: 2 }).added.length, 0);
});

test('inline blocks: hash known vector, skip comments and external scripts, normalise CRLF', () => {
  // The CSP3 specification's own example value for alert('Hello, world.');
  const known = "'sha256-qznLcsROx4GACP2dm0UCKCzCG+HiZ1guq6ZZDob/Tng='";
  const blocks = inlineBlocks(`<!-- <script>no</script> --><script data-a="x>y">alert('Hello, world.');</script><script src=x.js></script><style>\r\na{}\r\n</style>`);
  assert.equal(blocks.length, 2);
  assert.equal(blocks[0].hash, known);
  assert.equal(blocks[1].hash, hash('\na{}\n'));
});

test('only HTML-verified hashes reach the draft, computed over untrimmed text', () => {
  const lines = [report('script-src-elem', 'inline', { 'script-sample': 'go()' })];
  const base = "script-src 'self'";
  const loose = run(lines, { base });
  assert.equal(loose.policy, base);
  assert.equal(loose.inline[0].status, 'unverified');
  assert.deepEqual(loose.inline[0].hashes, [hash('go()')]);
  const exact = run(lines, { base, html: ['<script>\n go()\n</script>'] });
  assert.equal(exact.policy, `${base} ${hash('\n go()\n')}`);
  assert.equal(exact.unsafeInline[0].verdict, 'avoidable');
});

test('a 40 character sample is never hashed', () => {
  const r = run([report('script-src-elem', 'inline', { 'script-sample': 'x'.repeat(40) })]);
  assert.equal(r.inline[0].status, 'truncated');
  assert.deepEqual(r.inline[0].hashes, []);
});

test("flags 'unsafe-inline' and never switches it off by adding a hash", () => {
  const base = "script-src 'self' 'unsafe-inline'";
  const r = run([report('script-src-elem', 'inline', { 'script-sample': 'go()' })], { base, html: ['<script>go()</script>'] });
  assert.equal(r.policy, base);
  assert.equal(r.unsafeInline[0].verdict, 'masking');
  const neutral = run([report('img-src', 'data')], { base: "script-src 'unsafe-inline' 'nonce-a'" });
  assert.equal(neutral.unsafeInline[0].verdict, 'redundant');
});

test('many distinct inline blocks suggest a nonce; attributes are not hashed', () => {
  const many = run(Array.from({ length: 11 }, (_, i) => report('script-src-elem', 'inline', { 'script-sample': `u(${i})` })));
  assert.match(many.unsafeInline[0].advice, /nonce/);
  const attr = run([report('style-src-attr', 'inline', { 'script-sample': 'color:red' })]);
  assert.equal(attr.inline[0].status, 'attribute');
  assert.equal(attr.unsafeInline[0].verdict, 'not yet');
});

test('policy parsing: first duplicate wins, junk names are ignored', () => {
  assert.equal(formatPolicy(parsePolicy("IMG-SRC a.test; img-src b.test;; <x> y; script-src\n 'self'")), "img-src a.test; script-src 'self'");
});

test('text output escapes terminal control characters from reports', () => {
  const text = renderText(run([report('script-src-elem', 'inline', { 'script-sample': '\u001b[2J\u009bx' })]));
  assert.doesNotMatch(text, /[\u001b\u009b]/);
});

test('timestamped collector logs track the latest seen date per source', () => {
  const lines = [
    JSON.stringify({
      timestamp: '2026-12-25T10:00:00Z',
      report: {
        'csp-report': {
          'document-uri': 'https://a.test/',
          'effective-directive': 'img-src',
          'blocked-uri': 'https://x.test/1',
        },
      },
    }),
    JSON.stringify({
      timestamp: '2026-12-27T10:00:00Z',
      report: {
        'csp-report': {
          'document-uri': 'https://a.test/',
          'effective-directive': 'img-src',
          'blocked-uri': 'https://x.test/2',
        },
      },
    }),
    JSON.stringify({
      timestamp: '2026-12-26T10:00:00Z',
      report: {
        'csp-report': {
          'document-uri': 'https://a.test/',
          'effective-directive': 'img-src',
          'blocked-uri': 'https://x.test/3',
        },
      },
    }),
  ];

  const r = run(lines);

  assert.equal(r.added.length, 1);
  assert.equal(r.added[0].count, 3);
  assert.equal(r.added[0].lastSeen, '2026-12-27T10:00:00.000Z');
});

test('legacy logs without timestamps continue working', () => {
  const r = run([
    report('img-src', 'https://x.test/1'),
    report('img-src', 'https://x.test/2'),
  ]);

  assert.equal(r.added.length, 1);
  assert.equal(r.added[0].count, 2);
  assert.equal(r.added[0].lastSeen, null);
});

test('timestamped and legacy logs can be mixed', () => {
  const r = run([
    report('img-src', 'https://x.test/1'),
    JSON.stringify({
      timestamp: '2026-12-27T10:00:00Z',
      report: {
        'csp-report': {
          'document-uri': 'https://a.test/',
          'effective-directive': 'img-src',
          'blocked-uri': 'https://x.test/2',
        },
      },
    }),
  ]);

  assert.equal(r.added.length, 1);
  assert.equal(r.added[0].count, 2);
  assert.equal(r.added[0].lastSeen, '2026-12-27T10:00:00.000Z');
});

test('text output displays the last-seen date for added sources', () => {
  const r = run([
    JSON.stringify({
      timestamp: '2026-12-27T10:00:00Z',
      report: {
        'csp-report': {
          'document-uri': 'https://a.test/',
          'effective-directive': 'img-src',
          'blocked-uri': 'https://x.test/',
        },
      },
    }),
  ]);

  const output = renderText(r);

  assert.match(output, /last seen: 2026-12-27/);
});
