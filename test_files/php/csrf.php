<?php
// Test file: CSRF — PHP
session_start();

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: POST handler processes bank transfer without any CSRF token check
function process_transfer_vulnerable() {
    $amount = $_POST['amount'];
    $destination = $_POST['destination'];
    // No token validation — any site can forge this POST
    echo "Transferred " . $amount . " to " . $destination;
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: compares submitted token against session token before processing
function process_transfer_safe() {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        http_response_code(403);
        die("CSRF token mismatch");
    }
    $amount = $_POST['amount'];
    $destination = $_POST['destination'];
    echo "Transferred " . $amount . " to " . $destination;
}

function generate_csrf_token() {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
}
?>
