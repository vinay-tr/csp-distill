<?php
declare(strict_types=1);

// Minimal CSP report collector: appends each report body to a file as one line of JSON.
// Set CSP_REPORT_LOG to a path outside the web root.

const MAX_BODY = 65536;
const MAX_LOG = 50 * 1048576;

function finish(int $status): void
{
    http_response_code($status);
    exit;
}

// Query strings and fragments can hold tokens or personal data.
function strip_query($value, $key)
{
    $urls = ['document-uri', 'blocked-uri', 'source-file', 'referrer',
        'documentURL', 'blockedURL', 'sourceFile', 'url'];

    if (is_string($value) && in_array($key, $urls, true)) {
        return preg_split('/[?#]/', $value, 2)[0];
    }

    return $value;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    finish(405);
}

$type = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0]));

if (!in_array($type, [
    'application/csp-report',
    'application/reports+json',
    'application/json'
], true)) {
    finish(415);
}

$body = file_get_contents('php://input', false, null, 0, MAX_BODY + 1);

if ($body === false || strlen($body) > MAX_BODY) {
    finish(413);
}

$data = json_decode($body, true, 16);

if (!is_array($data)) {
    finish(400);
}

array_walk_recursive($data, function (&$value, $key) {
    $value = strip_query($value, $key);
});

$log = getenv('CSP_REPORT_LOG');

if ($log === false || $log === '') {
    error_log('csp-report.php: CSP_REPORT_LOG is not set');
    finish(500);
}

if (is_file($log) && filesize($log) >= MAX_LOG) {
    finish(503);
}

// Add a UTC timestamp to every collected report.
$entry = [
    'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
    'report' => $data,
];

$line = json_encode(
    $entry,
    JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
);

if ($line === false || file_put_contents(
    $log,
    $line . "\n",
    FILE_APPEND | LOCK_EX
) === false) {
    finish(500);
}

finish(204);
