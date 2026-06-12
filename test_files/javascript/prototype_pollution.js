// Test file: Prototype Pollution — JavaScript
// CVE-2025-46328 pattern — deep merge polutes Object.prototype
// ESLint security plugin does NOT reliably detect this logic flaw.

const express = require('express');
const router = express.Router();

// ── VULNERABLE ────────────────────────────────────────────────────────────────
function deepMergeVulnerable(target, source) {
    // VULNERABLE: merging user-controlled keys including __proto__ or constructor
    // Payload: {"__proto__": {"isAdmin": true}} poisons every {} in the process.
    for (const key of Object.keys(source)) {
        if (typeof source[key] === 'object' && source[key] !== null) {
            if (!target[key]) target[key] = {};
            deepMergeVulnerable(target[key], source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}

router.post('/settings_vulnerable', (req, res) => {
    const defaults = { theme: 'light', language: 'en' };
    const merged = deepMergeVulnerable(defaults, req.body);
    // After pollution: ({}).isAdmin === true for ALL objects in the app
    res.json({ settings: merged, isAdmin: ({}).isAdmin });
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
function deepMergeSafe(target, source) {
    // SAFE: explicitly blocks __proto__, constructor, and prototype keys
    for (const key of Object.keys(source)) {
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
            continue;
        }
        if (typeof source[key] === 'object' && source[key] !== null
            && !Array.isArray(source[key])) {
            target[key] = deepMergeSafe(target[key] || {}, source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}

router.post('/settings_safe', (req, res) => {
    const defaults = { theme: 'light', language: 'en' };
    const merged = deepMergeSafe(Object.create(null), req.body);
    res.json({ settings: merged });
});

module.exports = router;
