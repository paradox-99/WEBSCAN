<?php
// Test file: PHP Object Injection via unserialize() — PHP
// Attack: attacker supplies a crafted serialized string that triggers
// magic methods (__wakeup, __destruct, __toString) on deserialization.
// With a suitable gadget class in scope, this leads to RCE or file deletion.
// PHPCS Security standard does NOT detect unserialize with user input.

// ── Gadget class (simulating a real app class present in scope) ──────────────
class FileLogger {
    public string $logFile = '/var/log/app.log';
    public string $content = '';

    // GADGET: __destruct called automatically when object is garbage-collected
    public function __destruct() {
        // In a real app this writes to a log file — attacker sets $logFile
        // to a web-accessible path and $content to a PHP webshell.
        file_put_contents($this->logFile, $this->content);
    }
}

// ── VULNERABLE ────────────────────────────────────────────────────────────────
function load_preferences_vulnerable(string $cookie_data): mixed {
    // VULNERABLE: unserialize on user-controlled cookie data.
    // Attacker sends: O:10:"FileLogger":2:{s:7:"logFile";s:19:"/var/www/shell.php";
    //                 s:7:"content";s:29:"<?php system($_GET['c']); ?>";}
    // On deserialization __destruct fires → webshell written to disk.
    return unserialize($cookie_data);
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
function load_preferences_safe(string $cookie_data): mixed {
    // SAFE: json_decode only produces plain arrays/scalars — no object instantiation.
    $data = json_decode($cookie_data, true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        return [];
    }
    return $data;
}
?>
