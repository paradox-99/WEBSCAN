<?php
// Test file: XSS — PHP

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: $_GET echoed directly into HTML — attacker can inject scripts
function greet_user_vulnerable() {
    $name = $_GET['name'];
    echo "<h1>Hello, " . $name . "</h1>";
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: htmlspecialchars encodes dangerous characters before output
function greet_user_safe() {
    $name = htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
    echo "<h1>Hello, " . $name . "</h1>";
}
?>
