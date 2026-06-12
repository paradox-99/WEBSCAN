// Test file: XSS — JavaScript / Express
const express = require('express');
const router = express.Router();

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: raw user input injected into HTML response without escaping
router.get('/greet_vulnerable', (req, res) => {
    const name = req.query.name || '';
    res.send('<h1>Hello, ' + name + '</h1>');
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
function escapeHtml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

// SAFE: input is HTML-escaped before embedding in response
router.get('/greet_safe', (req, res) => {
    const name = escapeHtml(req.query.name || '');
    res.send(`<h1>Hello, ${name}</h1>`);
});

module.exports = router;
