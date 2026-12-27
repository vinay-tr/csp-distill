// Samples and URLs come from strangers: escape anything that could drive a terminal.
const clean = (s) => s.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

const headerName = (enforce) => `Content-Security-Policy${enforce ? '' : '-Report-Only'}`;

export const headerLine = (r, enforce) => `${headerName(enforce)}: ${clean(r.policy)}`;

// One ready-to-paste line for a server config. Sources use single quotes,
// so the outer quotes are double; escape anything that would end them.
export function snippetLine(r, format, enforce) {
  const policy = clean(r.policy).replace(/[\\"]/g, '\\$&');
  if (format === 'nginx') return `add_header ${headerName(enforce)} "${policy}" always;`;
  if (format === 'apache') return `Header set ${headerName(enforce)} "${policy}"`;
  return `header("${headerName(enforce)}: ${policy.replace(/\$/g, '\\$')}");`;
}

export function renderText(r, { enforce = false } = {}) {
  const out = [];
  const section = (title, rows) => rows.length && out.push('', title, ...rows.map((x) => `  ${clean(x)}`));
  const dropped = Object.values(r.dropped).reduce((a, b) => a + b, 0);

  out.push(`${plural(r.counts.violations, 'violation')} read, ${dropped} dropped as noise`);
  for (const [reason, n] of Object.entries(r.dropped)) out.push(`  ${String(n).padStart(5)}  ${clean(reason)}`);
  if (r.counts.malformed) out.push(`${plural(r.counts.malformed, 'line')} not valid JSON (first at line ${r.malformedLines.join(', ')})`);
  if (r.counts.other) out.push(`${plural(r.counts.other, 'JSON value')} not a CSP violation, skipped`);

  section('ADDED TO THE DRAFT', r.added.map((c) => `${String(c.count).padStart(5)}  ${c.target}  ${c.source}  (${c.pages[0] ?? 'no page'})`));
  section('INLINE BLOCKS', r.inline.flatMap((b) => [
    `${String(b.count).padStart(5)}  ${b.directive}  ${b.sample ? JSON.stringify(b.sample) : '(no sample)'}  [${b.status}]`,
    ...b.hashes.map((h) => `       ${h}${b.inDraft ? '' : '  (not in the draft)'}`),
    ...(b.advice ? [`       ${b.advice}`] : []),
  ]));
  section("'unsafe-inline'", r.unsafeInline.map((u) => `${u.directive}: ${u.verdict} - ${u.advice}`));
  section('NEEDS A HUMAN (not in the draft)', r.review.map((c) => `${String(c.count).padStart(5)}  ${c.directive}  ${c.source}  - ${c.reason}`));
  section('WARNINGS', r.warnings);
  out.push('', `DRAFT (started from: ${{ option: '--base', reports: 'original-policy in the reports', default: 'built-in default' }[r.base.from]})`, headerLine(r, enforce));
  return out.join('\n') + '\n';
}
