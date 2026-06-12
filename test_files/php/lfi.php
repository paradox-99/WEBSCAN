<?php
// Test file: Local File Inclusion (LFI) — PHP
// Attack: user-controlled path passed to include/require → reads arbitrary files.
// Payload: ?page=../../../../etc/passwd
// With PHP wrappers: ?page=php://filter/convert.base64-encode/resource=config.php
// PHPCS may partially flag this but misses wrapper-based bypasses.

// ── VULNERABLE ────────────────────────────────────────────────────────────────
function render_page_vulnerable(): void {
    // VULNERABLE: include with unsanitized $_GET — attacker uses path traversal
    // or PHP stream wrappers (php://filter, data://, expect://) to read or execute.
    $page = $_GET['page'];
    include($page . '.php');
}

// ── VULNERABLE (directory traversal via basename bypass) ─────────────────────
function render_template_vulnerable(): void {
    // VULNERABLE: basename() only strips directory separators — attacker uses
    // null-byte injection (PHP < 5.3.4) or php:// wrappers which basename() passes.
    $page = basename($_GET['template']);
    include('templates/' . $page);
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
function render_page_safe(): void {
    // SAFE: explicit allowlist — only known page names are accepted.
    $allowed = ['home', 'about', 'contact', 'faq'];
    $page = $_GET['page'] ?? 'home';
    if (!in_array($page, $allowed, true)) {
        http_response_code(404);
        die('Page not found');
    }
    include(__DIR__ . '/pages/' . $page . '.php');
}
?>
