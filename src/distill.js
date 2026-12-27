import { extract } from './parse.js';
import { classify, siteMatches } from './classify.js';
import { inlineBlocks, isTruncated, matchBlocks, sha256 } from './inline.js';
import {
  addSource, formatPolicy, governing, inlineIsNeutralised, parsePolicy, targetFor,
  usesStrictDynamic, usesUnsafeInline,
} from './policy.js';

export { extract, classify, inlineBlocks, parsePolicy, formatPolicy };

const DEFAULT_BASE = "default-src 'self'";
const MANY_BLOCKS = 10;
const bump = (map, key, n = 1) => map.set(key, (map.get(key) ?? 0) + n);
const byCount = (a, b) => b.count - a.count || (a.directive + a.source < b.directive + b.source ? -1 : 1);

/** Feed it lines, then call result(). Memory grows with distinct clusters, not with log size. */
export class Distiller {
  constructor({ base = null, sites = [], min = 1, html = [] } = {}) {
    Object.assign(this, { base, sites, min });
    this.htmlFiles = new Set(html.filter((page) => typeof page !== 'string').map((page) => page.file));
    this.blocks = html.flatMap((page) => typeof page === 'string'
      ? inlineBlocks(page)
      : inlineBlocks(page.html).map((block) => ({ ...block, file: page.file })));
    this.clusters = new Map();
    this.dropped = new Map();
    this.policies = new Map();
    this.counts = { lines: 0, violations: 0, malformed: 0, other: 0 };
    this.malformedLines = [];
  }

  line(text) {
    this.counts.lines++;
    if (!text.trim()) return;
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      this.counts.malformed++;
      if (this.malformedLines.length < 5) this.malformedLines.push(this.counts.lines);
      return;
    }
    this.json(json);
  }

  json(json) {
    const { violations, other } = extract(json);
    this.counts.other += other;
    for (const v of violations) this.violation(v);
  }

  violation(v) {
    this.counts.violations++;
    if (this.sites.length && !siteMatches(v.document, this.sites)) return bump(this.dropped, 'outside --site');
    const c = classify(v);
    if (c.action === 'drop') return bump(this.dropped, c.reason);
    if (v.policy) bump(this.policies, formatPolicy(parsePolicy(v.policy)));

    const source = c.action === 'inline' ? v.sample : c.source;
    const key = JSON.stringify([c.action, v.directive, source]);
    let cluster = this.clusters.get(key);
    if (!cluster) {
      cluster = { action: c.action, directive: v.directive, source, count: 0, pages: [] };
      if (c.reason) cluster.reason = c.reason;
      this.clusters.set(key, cluster);
    }
    cluster.count++;
    const page = v.document.split(/[?#]/)[0];
    if (page && cluster.pages.length < 3 && !cluster.pages.includes(page)) cluster.pages.push(page);
  }

  result() {
    const warnings = [];
    const seen = [...this.policies].sort((a, b) => b[1] - a[1]);
    const baseText = this.base ?? seen[0]?.[0] ?? DEFAULT_BASE;
    const baseFrom = this.base !== null ? 'option' : seen.length ? 'reports' : 'default';
    if (baseFrom === 'reports' && seen.length > 1) {
      warnings.push(`reports carry ${seen.length} different policies; started from the most common. Pass --base to choose.`);
    }
    if (baseFrom === 'default') {
      warnings.push(`no original-policy in the reports; started from "${DEFAULT_BASE}". Pass --base with the policy you served.`);
    }
    const base = parsePolicy(baseText);
    const policy = parsePolicy(baseText);
    if (formatPolicy(base).includes('{RANDOM}')) {
      warnings.push('the policy uses a nonce: replace {RANDOM} with a fresh value on every response.');
    }

    const clusters = [...this.clusters.values()].sort(byCount);
    const added = [];
    const review = [];
    const inline = [];
    const matchedFiles = new Set();

    for (const { action, ...c } of clusters) {
      const governor = governing(base, c.directive);
      const current = governor ? base.get(governor) : [];
      if (action === 'review') review.push(c);
      else if (action === 'inline') inline.push(this.#inline(c, matchedFiles));
      else if (c.count < this.min) review.push({ ...c, reason: `seen fewer than ${this.min} times` });
      else if (/^(script|worker)-src/.test(c.directive) && usesStrictDynamic(current)) {
        review.push({ ...c, reason: "'strict-dynamic' ignores host sources; give the script a nonce or hash" });
      } else if (current.includes(c.source)) {
        review.push({ ...c, reason: 'already allowed by the base policy; it may redirect to another host' });
      } else {
        const target = targetFor(base, c.directive);
        addSource(policy, target, c.source);
        added.push({ ...c, target });
      }
    }

    for (const block of inline) {
      if (block.status !== 'verified') continue;
      const list = base.get(governing(base, block.directive)) ?? [];
      if (usesUnsafeInline(list) && !inlineIsNeutralised(list)) continue; // a hash would switch 'unsafe-inline' off
      for (const hash of block.hashes) addSource(policy, targetFor(base, block.directive), hash);
      block.inDraft = true;
    }

    for (const file of this.htmlFiles) {
      if (!matchedFiles.has(file)) warnings.push(`--html file ${file}: no reported inline blocks matched`);
    }

    return {
      policy: formatPolicy(policy),
      base: { policy: formatPolicy(base), from: baseFrom },
      counts: this.counts,
      malformedLines: this.malformedLines,
      dropped: Object.fromEntries([...this.dropped].sort((a, b) => b[1] - a[1])),
      added,
      inline,
      review,
      unsafeInline: unsafeInlineVerdicts(base, inline),
      warnings,
    };
  }

  #inline({ source: sample, ...c }, matchedFiles) {
    const block = { ...c, sample, hashes: [], inDraft: false };
    if (c.directive.endsWith('-attr')) {
      block.status = 'attribute';
      block.advice = c.directive.startsWith('script')
        ? "move the on* handler to addEventListener; a hash here also needs 'unsafe-hashes'"
        : "move the style attribute to a class; a hash here also needs 'unsafe-hashes'";
      return block;
    }
    const matches = matchBlocks(this.blocks, c.directive.startsWith('style') ? 'style' : 'script', sample);
    if (!sample.trim()) {
      block.status = 'no-sample';
      block.advice = "add 'report-sample' to this directive so reports identify the block";
    } else if (matches.length) {
      block.status = 'verified';
      block.hashes = [...new Set(matches.map((b) => b.hash))];
      for (const match of matches) if (match.file !== undefined) matchedFiles.add(match.file);
    } else if (isTruncated(sample)) {
      block.status = 'truncated';
      block.advice = 'sample is cut at 40 characters; pass the page with --html to hash the whole block';
    } else {
      block.status = 'unverified';
      block.hashes = [sha256(sample)];
      block.advice = 'hashed from the sample, but browsers may trim whitespace first; confirm with --html';
    }
    return block;
  }
}

function unsafeInlineVerdicts(base, inline) {
  const out = [];
  for (const [directive, list] of base) {
    if (!usesUnsafeInline(list)) continue;
    out.push(
      inlineIsNeutralised(list)
        ? { directive, verdict: 'redundant', advice: "browsers ignore 'unsafe-inline' next to a nonce or hash; it only affects CSP1 browsers" }
        : { directive, verdict: 'masking', advice: "'unsafe-inline' stops inline violations being reported; remove it from the report-only policy and collect again" },
    );
  }
  for (const kind of ['script', 'style']) {
    const blocks = inline.filter((b) => b.directive.startsWith(kind) && b.status !== 'attribute');
    const attrs = inline.filter((b) => b.directive.startsWith(kind) && b.status === 'attribute').length;
    if (!blocks.length && !attrs) continue;
    const open = blocks.filter((b) => b.status !== 'verified').length;
    const directive = `${kind}-src`;
    if (blocks.length > MANY_BLOCKS) {
      out.push({ directive, verdict: 'avoidable', advice: `${blocks.length} distinct inline blocks: probably generated per request, use a nonce rather than hashes` });
    } else if (!open && !attrs) {
      out.push({ directive, verdict: 'avoidable', advice: `every reported inline block (${blocks.length}) has a verified hash` });
    } else {
      const parts = [open && `${open} inline block(s) without a verified hash`, attrs && `${attrs} inline attribute(s) to move out of the HTML`];
      out.push({ directive, verdict: 'not yet', advice: parts.filter(Boolean).join(', ') });
    }
  }
  return out;
}
