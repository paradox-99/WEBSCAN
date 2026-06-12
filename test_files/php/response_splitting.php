<?php
// Test file: HTTP Response Splitting + Header Injection — PHP
// Attack: CRLF (\r\n) injected into header() → attacker injects arbitrary
// HTTP headers or a second response body (cache poisoning, XSS via headers).
// Payload: ?redirect=https://good.com%0d%0aSet-Cookie:%20session=evil
// PHPCS does NOT detect header() with user input that allows CRLF injection.

// ── VULNERABLE ────────────────────────────────────────────────────────────────
function redirect_after_login_vulnerable(): void {
    // VULNERABLE: $_GET value passed directly to header().
    // PHP < 7.3 does not strip \r\n from header() — allows full response splitting.
    // Even in PHP 7.3+ the Location value can poison downstream caches.
    $url = $_GET['redirect'] ?? '/dashboard';
    header("Location: " . $url);
    exit;
}

function set_language_cookie_vulnerable(): void {
    // VULNERABLE: language parameter injected into Set-Cookie header.
    // Payload: ?lang=en%0d%0aSet-Cookie:%20admin=1
    $lang = $_GET['lang'] ?? 'en';
    header("Set-Cookie: lang=" . $lang . "; Path=/");
    exit;
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
function redirect_after_login_safe(): void {
    // SAFE: strips all CR (\r) and LF (\n) from the URL before using in header().
    // Also validates the URL is relative or on an allowed host.
    $url = $_GET['redirect'] ?? '/dashboard';
    $url = str_replace(["\r", "\n", "%0d", "%0a", "%0D", "%0A"], '', $url);
    $parsed = parse_url($url);
    if (!empty($parsed['host'])) {
        // External host — reject and fall back
        $url = '/dashboard';
    }
    header("Location: " . $url);
    exit;
}

function set_language_cookie_safe(): void {
    // SAFE: uses setcookie() API which handles encoding automatically — no raw header injection.
    $lang = $_GET['lang'] ?? 'en';
    if (!preg_match('/^[a-z]{2}(-[A-Z]{2})?$/', $lang)) {
        $lang = 'en';
    }
    setcookie('lang', $lang, ['path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
}
?>
