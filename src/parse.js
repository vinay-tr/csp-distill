
// Turns raw log lines into a flat list of normalised violations.

const pick = (o, ...keys) => {
  for (const k of keys) {
    if (typeof o[k] === 'string') return o[k];
  }
  return '';
};

const isObject = (v) =>
  v !== null && typeof v === 'object' && !Array.isArray(v);

function validTimestamp(value) {
  if (typeof value !== 'string') return null;

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return null;

  return date.toISOString();
}

function normalise(b) {
  // Old browsers put the whole directive in violated-directive.
  const directive =
    pick(b, 'effective-directive', 'effectiveDirective') ||
    pick(b, 'violated-directive');

  return {
    directive: directive.trim().split(/\s+/)[0].toLowerCase(),
    blocked: pick(b, 'blocked-uri', 'blockedURL').trim(),
    document: pick(b, 'document-uri', 'documentURL').trim(),
    source: pick(b, 'source-file', 'sourceFile').trim(),
    sample: pick(b, 'script-sample', 'sample'),
    policy: pick(b, 'original-policy', 'originalPolicy').trim(),
  };
}

/**
 * Accepts every shape seen on the wire:
 * {"csp-report": {...}} (report-uri),
 * a Reporting API array or single {type, body} report,
 * and an unwrapped legacy body.
 *
 * Also accepts timestamped collector entries:
 * {timestamp, report}.
 *
 * Returns {violations, other}.
 */
export function extract(json) {
  const out = { violations: [], other: 0 };

  for (const entry of Array.isArray(json) ? json : [json]) {
    let report = entry;
    let timestamp = null;

    // New timestamped collector format.
    if (isObject(entry) && 'report' in entry) {
      timestamp = validTimestamp(entry.timestamp);
      report = entry.report;
    }

    for (const item of Array.isArray(report) ? report : [report]) {
      let body = null;

      if (isObject(item)) {
        if (isObject(item['csp-report'])) {
          body = item['csp-report'];
        } else if (
          item.type === 'csp-violation' &&
          isObject(item.body)
        ) {
          body = item.body;
        } else if ('blocked-uri' in item) {
          body = item;
        }
      }

      const violation = body && normalise(body);

      if (violation && violation.directive) {
        out.violations.push({
          ...violation,
          timestamp,
        });
      } else {
        out.other++;
      }
    }
  }

  return out;
}
