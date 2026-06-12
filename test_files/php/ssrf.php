<?php
// Test file: SSRF — PHP

$ALLOWED_HOSTS = ['api.trusted.com', 'data.example.com'];

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: file_get_contents fetches arbitrary user-supplied URL — internal network exposure
function fetch_url_vulnerable() {
    $url = $_GET['url'];
    $content = file_get_contents($url);
    echo $content;
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: parses URL and checks host against an allowlist before fetching
function fetch_url_safe() {
    global $ALLOWED_HOSTS;
    $url = $_GET['url'];
    $parsed = parse_url($url);
    if (!$parsed || !isset($parsed['host'])) {
        http_response_code(400);
        die("Invalid URL");
    }
    if (!in_array($parsed['host'], $ALLOWED_HOSTS)) {
        http_response_code(403);
        die("Host not allowed");
    }
    $content = file_get_contents($url);
    echo $content;
}
?>
