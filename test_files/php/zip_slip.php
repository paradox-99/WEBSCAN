<?php
// Test file: Zip Slip (Path Traversal via Archive Extraction) — PHP
// CVE-2024-57728 (SimpleHelp), CVE-2025-3445 (Apache Archiver)
// Attack: archive entry named "../../var/www/html/shell.php" extracts outside
// the intended directory — overwrites web-accessible files or config.
// PHPCS does NOT detect this pattern.

// ── VULNERABLE ────────────────────────────────────────────────────────────────
function extract_upload_vulnerable(string $zip_path, string $extract_to): void {
    // VULNERABLE: extracts every entry using its original filename without
    // checking whether realpath() lands outside $extract_to.
    $zip = new ZipArchive();
    if ($zip->open($zip_path) !== true) {
        throw new RuntimeException("Cannot open zip");
    }
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $entry = $zip->getNameIndex($i);
        $dest  = $extract_to . DIRECTORY_SEPARATOR . $entry;
        // Entry "../../evil.php" writes outside $extract_to — Zip Slip!
        copy("zip://{$zip_path}#{$entry}", $dest);
    }
    $zip->close();
}

// ── SAFE ──────────────────────────────────────────────────────────────────────
function extract_upload_safe(string $zip_path, string $extract_to): void {
    // SAFE: resolves each entry's destination path and verifies it starts with
    // the intended extract directory — any traversal attempt throws an exception.
    $extract_to = rtrim(realpath($extract_to), DIRECTORY_SEPARATOR);
    $zip = new ZipArchive();
    if ($zip->open($zip_path) !== true) {
        throw new RuntimeException("Cannot open zip");
    }
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $entry    = $zip->getNameIndex($i);
        $destPath = realpath($extract_to . DIRECTORY_SEPARATOR . dirname($entry));
        if ($destPath === false || strpos($destPath, $extract_to) !== 0) {
            $zip->close();
            throw new RuntimeException("Zip Slip detected: {$entry}");
        }
        $zip->extractTo($extract_to, $entry);
    }
    $zip->close();
}
?>
