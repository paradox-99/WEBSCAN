<?php
// Test file: SQL Injection — PHP

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: $_GET value concatenated directly into MySQL query
function get_user_vulnerable($conn) {
    $username = $_GET['username'];
    $query = "SELECT * FROM users WHERE username = '" . $username . "'";
    $result = mysqli_query($conn, $query);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: prepared statement with bound parameter prevents injection
function get_user_safe($conn) {
    $username = $_GET['username'];
    $stmt = mysqli_prepare($conn, "SELECT * FROM users WHERE username = ?");
    mysqli_stmt_bind_param($stmt, "s", $username);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}
?>
