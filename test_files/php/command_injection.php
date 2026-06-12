<?php
// Test file: Command Injection — PHP

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: $_GET['host'] passed directly to shell_exec — arbitrary command execution
function ping_host_vulnerable() {
    $host = $_GET['host'];
    $output = shell_exec("ping -c 1 " . $host);
    echo "<pre>" . $output . "</pre>";
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: input validated and escaped with escapeshellarg before use
function ping_host_safe() {
    $host = $_GET['host'];
    if (!preg_match('/^[a-zA-Z0-9.\-]+$/', $host)) {
        http_response_code(400);
        die("Invalid hostname");
    }
    $safe_host = escapeshellarg($host);
    $output = shell_exec("ping -c 1 " . $safe_host);
    echo "<pre>" . htmlspecialchars($output) . "</pre>";
}
?>
