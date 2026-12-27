#!/usr/bin/env node
import { createReadStream, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { Distiller } from '../src/distill.js';
import { headerLine, renderText } from '../src/render.js';

const HELP = `Usage: csp-distill [options] [reports.ndjson ...]     (stdin when no file is given)

Reads CSP violation reports, one JSON value per line, and prints a draft policy.

  --base <policy>    policy to start from (default: the most common original-policy in the reports)
  --html <file>      saved page used to compute exact inline hashes (repeatable)
  --site <host>      only trust reports about this host; *.example.com allowed (repeatable)
  --min <n>          hold back sources seen fewer than n times (default 1)
  --format <f>       text (default), header (the draft only) or json
  --enforce          name the header Content-Security-Policy instead of ...-Report-Only
  -h, --help         show this help

Exit codes: 0 draft printed, 1 no usable reports or unreadable file, 2 bad usage.
`;

const die = (code, message) => {
  process.stderr.write(`csp-distill: ${message}\n`);
  process.exit(code);
};

let args;
try {
  args = parseArgs({
    allowPositionals: true,
    options: {
      base: { type: 'string' },
      html: { type: 'string', multiple: true, default: [] },
      site: { type: 'string', multiple: true, default: [] },
      min: { type: 'string', default: '1' },
      format: { type: 'string', default: 'text' },
      enforce: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
} catch (e) {
  die(2, `${e.message}\nTry --help.`);
}
const { values: opt, positionals: files } = args;
if (opt.help) {
  process.stdout.write(HELP);
  process.exit(0);
}
if (!/^[1-9]\d*$/.test(opt.min)) die(2, '--min must be a positive whole number');
if (!['text', 'header', 'json'].includes(opt.format)) die(2, '--format must be text, header or json');
if (!files.length && process.stdin.isTTY) die(2, 'no input. Pass a report file or pipe one in. Try --help.');

const lineCount = (text) => {
  if (!text) return 0;
  const lines = text.split(/\r\n|\n|\r/);
  if (lines.at(-1) === '') lines.pop();
  return lines.length;
};

try {
  const distiller = new Distiller({
    base: opt.base ?? null,
    html: opt.html.map((f) => readFileSync(f, 'utf8')),
    sites: opt.site.map((s) => s.toLowerCase()),
    min: Number(opt.min),
  });
  for (const file of files.length ? files : [null]) {
    if (file === null) {
      process.stdin.on('error', (e) => die(1, e.message));
      for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) distiller.line(line);
      continue;
    }

    // Named files may be a single pretty-printed JSON document or an array of
    // reports. Keep stdin line-oriented so pipes remain suitable for NDJSON.
    const text = readFileSync(file, 'utf8');
    try {
      const document = JSON.parse(text);
      distiller.counts.lines += lineCount(text);
      distiller.json(document);
    } catch {
      const input = createReadStream(file);
      input.on('error', (e) => die(1, e.message));
      for await (const line of createInterface({ input, crlfDelay: Infinity })) distiller.line(line);
    }
  }
  const result = distiller.result();
  if (!result.counts.violations) {
    die(1, `no CSP violations found (${result.counts.malformed} invalid lines, ${result.counts.other} other JSON values). Input must be one JSON value per line.`);
  }
  if (opt.format === 'json') process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  else if (opt.format === 'header') process.stdout.write(headerLine(result, opt.enforce) + '\n');
  else process.stdout.write(renderText(result, opt));
} catch (e) {
  die(1, e.message);
}
