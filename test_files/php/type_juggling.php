<?php
// Test file: PHP Type Juggling — PHP
// PHP's loose comparison (==) converts types before comparing.
// "Magic hash" attack: MD5("240610708") == "0e462097431906509019562988736854"
// Both start with "0e" so PHP evaluates them as 0 * 10^n == 0 * 10^n → TRUE.
// Also: "0" == false == null == "" == 0 in loose comparison.
// PHPCS has NO rule for this — pure logic vulnerability.

// ── VULNERABLE ────────────────────────────────────────────────────────────────
function verify_password_hash_vulnerable(string $input, string $stored_hash): bool {
    // VULNERABLE: loose == comparison between two MD5 hex strings.
    // If both happen to match /^0e[0-9]+$/, PHP treats them as floats = 0 == 0.
    // Attacker finds a collision string whose MD5 starts with 0e (magic hash).
    return md5($input) == $stored_hash;
}

function check_admin_token_vulnerable(mixed $token): bool {
    // VULNERABLE: user supplies token=0 (integer zero).
    // PHP loose-compares: 0 == "anystring" → TRUE because "anystring" casts to 0.
    $valid_token = "secretAdminToken123";
    return $token == $valid_token;
}

function check_array_search_vulnerable(mixed $user_role): bool {
    // VULNERABLE: in_array without strict mode — in_array(0, ["admin","user"]) is TRUE
    // because 0 == "admin" (non-numeric string casts to 0).
    $admin_roles = ["superadmin", "admin"];
    return in_array($user_role, $admin_roles);
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
function verify_password_hash_safe(string $input, string $stored_hash): bool {
    // SAFE: password_hash/password_verify uses bcrypt — no type juggling possible.
    return password_verify($input, $stored_hash);
}

function check_admin_token_safe(mixed $token): bool {
    // SAFE: strict === comparison — type AND value must match.
    $valid_token = "secretAdminToken123";
    return $token === $valid_token;
}

function check_array_search_safe(mixed $user_role): bool {
    // SAFE: strict third argument prevents type coercion in in_array.
    $admin_roles = ["superadmin", "admin"];
    return in_array($user_role, $admin_roles, true);
}
?>
