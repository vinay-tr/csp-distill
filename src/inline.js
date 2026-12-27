import { createHash } from 'node:crypto';

export const SAMPLE_LIMIT = 40; // CSP3 4.2.3: a sample is the first 40 characters

export const sha256 = (text) => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;

/** True when the sample may be only the start of the block, so hashing it would be meaningless. */
export const isTruncated = (sample) => [...sample].length >= SAMPLE_LIMIT || sample.length >= SAMPLE_LIMIT || sample.endsWith('…');

const TAGS = /<!--[\s\S]*?-->|<(script|style)\b((?:"[^"]*"|'[^']*'|[^'">])*)>([\s\S]*?)<\/\1\s*>/gi;

/** Inline <script> and <style> blocks of a served HTML page, hashed the way a browser would. */
export function inlineBlocks(html, file = null) {
  const blocks = [];
  // The HTML parser turns CRLF and CR into LF before the hash is taken.
  for (const [, tag, attrs, text] of html.replace(/\r\n?/g, '\n').matchAll(TAGS)) {
    if (!tag || (tag.toLowerCase() === 'script' && /(^|\s)src\s*=/i.test(attrs))) continue;
    blocks.push({ kind: tag.toLowerCase(), text, hash: sha256(text), ...(file ? { file } : {}) });
  }
  return blocks;
}

/** Chromium trims whitespace before sampling, others may not, so compare trimmed text. */
export function matchBlocks(blocks, kind, sample) {
  const wanted = sample.replace(/…$/, '').replace(/\r\n?/g, '\n').trim();
  if (!wanted) return [];
  return blocks.filter((b) => {
    if (b.kind !== kind) return false;
    const text = b.text.trim();
    return isTruncated(sample) ? text.startsWith(wanted) : text === wanted;
  });
}
