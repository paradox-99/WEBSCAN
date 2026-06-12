// Test file: JWT 'none' Algorithm Vulnerability — JavaScript
// Attack: attacker changes header alg to "none", removes signature entirely.
// Server verifies an unsigned token as valid if it trusts the header's alg field.
// ESLint has no rule for this. Pure logic vulnerability in JWT handling.

const express = require('express');
const jwt = require('jsonwebtoken');
const router = express.Router();

const SECRET = 'super-secret-key';

// ── VULNERABLE ────────────────────────────────────────────────────────────────
function verifyTokenVulnerable(token) {
    // VULNERABLE: passing {algorithms: undefined} or omitting algorithms whitelist
    // allows jsonwebtoken to accept 'none' algorithm — no signature required.
    // Attacker crafts: base64({"alg":"none","typ":"JWT"}).base64({"admin":true}).
    try {
        return jwt.verify(token, SECRET);   // no algorithms whitelist
    } catch (err) {
        return null;
    }
}

router.get('/admin_vulnerable', (req, res) => {
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.split(' ')[1];
    const payload = verifyTokenVulnerable(token);
    if (payload && payload.admin) return res.json({ message: 'Welcome admin', payload });
    res.status(403).json({ error: 'Forbidden' });
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
function verifyTokenSafe(token) {
    // SAFE: explicit algorithms whitelist rejects 'none' and any other unexpected alg.
    try {
        return jwt.verify(token, SECRET, { algorithms: ['HS256'] });
    } catch (err) {
        return null;
    }
}

router.get('/admin_safe', (req, res) => {
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.split(' ')[1];
    const payload = verifyTokenSafe(token);
    if (payload && payload.admin) return res.json({ message: 'Welcome admin', payload });
    res.status(403).json({ error: 'Forbidden' });
});

module.exports = router;
