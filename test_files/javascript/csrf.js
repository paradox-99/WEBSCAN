// Test file: CSRF — JavaScript / Express
const express = require('express');
const router = express.Router();

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: POST route processes state-changing action without CSRF token check
router.post('/transfer_vulnerable', (req, res) => {
    const { amount, destination } = req.body;
    // No CSRF token validation — cross-site requests accepted freely
    processTransfer(amount, destination);
    res.json({ status: 'ok', amount, destination });
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: validates double-submit CSRF token before processing
router.post('/transfer_safe', (req, res) => {
    const csrfHeader = req.headers['x-csrf-token'];
    const csrfCookie = req.cookies && req.cookies['csrf_token'];
    if (!csrfHeader || csrfHeader !== csrfCookie) {
        return res.status(403).json({ error: 'CSRF token mismatch' });
    }
    const { amount, destination } = req.body;
    processTransfer(amount, destination);
    res.json({ status: 'ok', amount, destination });
});

function processTransfer(amount, destination) {
    // mock transfer logic
    console.log(`Transfer: ${amount} -> ${destination}`);
}

module.exports = router;
