# csp-distill

Turn a log of CSP report-only violations into a draft `Content-Security-Policy`, without the browser-extension noise.

For people who run a website, have wanted a CSP for a while, and stopped when the report log filled up with junk. It is an offline command-line tool with no dependencies, plus a small PHP file that collects the reports if you have nowhere to send them.

## What it prints


$ node bin/csp-distill.js --html test/fixtures/cart.html test/fixtures/reports.ndjson
40 violations read, 11 dropped as noise
     10  browser extension
      1  document is not http(s)
1 line not valid JSON (first at line 41)
1 JSON value not a CSP violation, skipped

ADDED TO THE DRAFT
    10  script-src  https://js.payments.example  (https://shop.example.com/cart)  [last seen: unknown]
     5  img-src  data:  (https://shop.example.com/cart)  [last seen: unknown]
     4  img-src  https://img.cdn.example  (https://shop.example.com/cart)  [last seen: unknown]
     1  connect-src  https://api.payments.example  (https://shop.example.com/cart)  [last seen: unknown]
     1  font-src  https://fonts.cdn.example  (https://shop.example.com/cart)  [last seen: unknown]
     1  frame-src  https://js.payments.example  (https://shop.example.com/cart)  [last seen: unknown]


INLINE BLOCKS
      3  script-src-elem  "window.shop = { currency: \"INR\", locale:"  [verified]
         'sha256-zJrC1NKiiZZdCedMQB2EAvhWTvXw2p1rbqSsfPuB0NY='
      1  script-src-attr  "openCart()"  [attribute]
         move the on* handler to addEventListener; a hash here also needs 'unsafe-hashes'
      1  style-src-elem  ".hero{color:#123}"  [verified]
         'sha256-w7iJJSxkO4aTyBRX6NDs8zh3Bpp4mcyyNMLiTaDBnC0='

'unsafe-inline'
  script-src: not yet - 1 inline attribute(s) to move out of the HTML
  style-src: avoidable - every reported inline block (1) has a verified hash

NEEDS A HUMAN (not in the draft)
      1  script-src-elem  blob:  - blob: in script-src-elem is broad; often injected, check before allowing
      1  script-src  eval  - needs 'unsafe-eval'; find the eval/new Function call and remove it

DRAFT (started from: original-policy in the reports)
Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' 'report-sample' https://js.payments.example 'sha256-zJrC1NKiiZZdCedMQB2EAvhWTvXw2p1rbqSsfPuB0NY='; style-src 'self' 'report-sample' 'sha256-w7iJJSxkO4aTyBRX6NDs8zh3Bpp4mcyyNMLiTaDBnC0='; report-uri /csp-report.php; img-src 'self' data: https://img.cdn.example; connect-src 'self' https://api.payments.example; font-src 'self' https://fonts.cdn.example; frame-src 'self' https://js.payments.example


## Install and run

Needs Node 22 or newer. There is nothing to `npm install`.

```
$ node bin/csp-distill.js --html test/fixtures/cart.html test/fixtures/reports.ndjson
40 violations read, 11 dropped as noise
     10  browser extension
      1  document is not http(s)
1 line not valid JSON (first at line 41)
1 JSON value not a CSP violation, skipped

ADDED TO THE DRAFT
     10  script-src  https://js.payments.example  (https://shop.example.com/cart)  [last seen: unknown]
      5  img-src  data:  (https://shop.example.com/cart)  [last seen: unknown]
      4  img-src  https://img.cdn.example  (https://shop.example.com/cart)  [last seen: unknown]
      1  connect-src  https://api.payments.example  (https://shop.example.com/cart)  [last seen: unknown]
      1  font-src  https://fonts.cdn.example  (https://shop.example.com/cart)  [last seen: unknown]
      1  frame-src  https://js.payments.example  (https://shop.example.com/cart)  [last seen: unknown]

INLINE BLOCKS
      3  script-src-elem  "window.shop = { currency: \"INR\", locale:"  [verified]
         'sha256-zJrC1NKiiZZdCedMQB2EAvhWTvXw2p1rbqSsfPuB0NY='
      1  script-src-attr  "openCart()"  [attribute]
         move the on* handler to addEventListener; a hash here also needs 'unsafe-hashes'
      1  style-src-elem  ".hero{color:#123}"  [verified]
         'sha256-w7iJJSxkO4aTyBRX6NDs8zh3Bpp4mcyyNMLiTaDBnC0='

'unsafe-inline'
  script-src: not yet - 1 inline attribute(s) to move out of the HTML
  style-src: avoidable - every reported inline block (1) has a verified hash

NEEDS A HUMAN (not in the draft)
      1  script-src-elem  blob:  - blob: in script-src-elem is broad; often injected, check before allowing
      1  script-src  eval  - needs 'unsafe-eval'; find the eval/new Function call and remove it

DRAFT (started from: original-policy in the reports)
Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' 'report-sample' https://js.payments.example 'sha256-zJrC1NKiiZZdCedMQB2EAvhWTvXw2p1rbqSsfPuB0NY='; style-src 'self' 'report-sample' 'sha256-w7iJJSxkO4aTyBRX6NDs8zh3Bpp4mcyyNMLiTaDBnC0='; report-uri /csp-report.php; img-src 'self' data: https://img.cdn.example; connect-src 'self' https://api.payments.example; font-src 'self' https://fonts.cdn.example; frame-src 'self' https://js.payments.example
```

Run the tests:

```sh
npm test
```

The two collector tests need a `php` binary and are skipped without one.

## Use it on your site

**1. Collect.** Put `collector/csp-report.php` on your site and set the environment variable `CSP_REPORT_LOG` to a file outside the web root that PHP can write to. Then send a report-only header, which blocks nothing:

```
Reporting-Endpoints: csp="https://www.example.com/csp-report.php"
Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' 'report-sample'; style-src 'self' 'report-sample'; report-uri /csp-report.php; report-to csp
```

`'report-sample'` matters: without it the browser does not say which inline block it hit. Any other collector works too, as long as it writes each request body as one line of JSON.

**2. Distill.** Save the pages that have inline scripts, then:

```sh
curl -s https://www.example.com/ > home.html
node bin/csp-distill.js --site www.example.com --html home.html reports.ndjson
```

**3. Repeat.** Serve the draft, still report-only, and collect again. When only things you are happy to block are left, print the enforcing header:

```sh
node bin/csp-distill.js --site www.example.com --html home.html --enforce --format header reports.ndjson
```

### More examples

Start from the policy you already serve, and hold back anything seen fewer than 5 times:

```sh
node bin/csp-distill.js --base "default-src 'self'; img-src 'self' data:" --min 5 reports.ndjson
```

Read compressed logs from stdin and list the added hosts with `jq`:

```sh
zcat reports.ndjson.gz | node bin/csp-distill.js --format json | jq -r '.added[].source'
```

`node bin/csp-distill.js --help` lists every option and exit code.

## What it decides, and what it leaves to you

| In the report | Result |
|---|---|
| `chrome-extension`, `moz-extension`, `safari-extension`, `safari-web-extension` and similar, in the blocked URL, source file or page | dropped, counted |
| http(s) or ws(s) host | `scheme://host` added to the directive; your own origin becomes `'self'` |
| `data:` in images, fonts and media; `blob:` in images, media and workers | added |
| `data:` or `blob:` anywhere else | listed for you, not added |
| inline block found in an `--html` page | exact `sha256` added |
| inline block known only from its sample | hash printed as unverified, or not at all if the sample is cut |
| `on*` and `style` attributes, `eval`, WebAssembly, `frame-ancestors`, `base-uri` | listed for you, not added |

It never adds an `'unsafe-*'` keyword. If your base policy already has `'unsafe-inline'`, it is kept and flagged.

## Why it exists, and how it differs

A CSP report log is mostly repetition and things your site never loaded. Adding every blocked URL gives you a policy that allows strangers' browser extensions, `'unsafe-inline'`, or both.

Other tools cover parts of this, and may suit you better:

- [csp_toolkit](https://github.com/sampsonc/csp_toolkit) (Python) does much more: grading, bypass checks, SARIF. It can also patch a policy from reports. In version 0.9.0 its report parser took legacy-format JSON rather than NDJSON or Reporting API bodies, added extension origins, and suggested `'unsafe-inline'` for inline blocks.
- [csp_scout](https://github.com/jmoniz/csp_scout) (Go and Svelte) is a self-hosted dashboard where you approve origins by hand. Choose it if you want a UI.
- [go-csp-collector](https://github.com/jacobbednarz/go-csp-collector) collects reports and does not write policies.
- [CSP Evaluator](https://github.com/google/csp-evaluator) judges a finished policy. Run your draft through it.

This one is for the step in the middle: a log file in, a careful draft out, and no server to run.

## Gotchas

- **It is a draft.** It only knows about pages your visitors opened while you were collecting. Checkout, admin and error pages are the usual gaps.
- **Anyone can post to a report endpoint.** Someone can send fake reports to get their host into your draft. Use `--site` and `--min`, pass `--base` rather than trusting the policy found in the reports, and read every added host. Page URLs can be faked too, so `--site` filters noise, not attackers.
- **Hashes from samples can be wrong.** Chromium trims whitespace before it takes the 40-character sample, but the hash covers the untrimmed text. That is why only `--html` hashes go into the draft.
- **Save the HTML as served**, with `curl` or view-source. The browser's "Save as" rewrites the page.
- **Inline scripts that change per request** cannot be hashed. Use a nonce. If your policy has one, the draft shows `'nonce-{RANDOM}'` for your server to fill in.
- **Redirects.** Browsers report the URL before the redirect, so the final host may be missing. The tool says so when a blocked source was already allowed.
- **`'unsafe-inline'` hides problems.** While it is in the report-only policy, inline blocks are not reported at all.
- **Endpoint on another origin:** Reporting API requests then need CORS, which the PHP file does not handle. Keep it on the same origin.
- **One JSON value per line.** A pretty-printed file has to be compacted first, for example with `jq -c .`.

## License

MIT, Vinay Kumar. See [CONTRIBUTING.md](CONTRIBUTING.md) to help and [SECURITY.md](SECURITY.md) to report a vulnerability.
