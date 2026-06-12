// Test file: Open Redirect — JavaScript / Express
// CVE-2024-29041 (Express.js res.location() bypass via //evil.com)
// ESLint security plugin has no rule for open redirect.
// Subtle: even a leading-slash check can be bypassed with //evil.com or /\evil.com

const express = require('express');
const { URL } = require('url');
const router = express.Router();

const ALLOWED_HOSTS = ['myapp.com', 'www.myapp.com', 'api.myapp.com'];

// ── VULNERABLE ────────────────────────────────────────────────────────────────
router.get('/login_vulnerable', (req, res) => {
    // VULNERABLE: naively checks for leading '/' but //evil.com also starts with /
    // and browsers interpret it as https://evil.com — classic open redirect bypass.
    const next = req.query.next || '/dashboard';
    if (next.startsWith('/')) {
        return res.redirect(next);   // //evil.com passes this check
    }
    res.redirect('/dashboard');
});

// ── VULNERABLE (second pattern) ───────────────────────────────────────────────
router.get('/oauth_callback_vulnerable', (req, res) => {
    // VULNERABLE: blindly redirects to any return_to URL after OAuth success.
    // Enables phishing: attacker links /oauth?return_to=https://evil.com/steal
    const returnTo = req.query.return_to;
    res.redirect(returnTo);
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
router.get('/login_safe', (req, res) => {
    // SAFE: parses URL fully and validates host against an allowlist.
    // Relative paths (no host) are allowed for same-origin redirects.
    const next = req.query.next || '/dashboard';
    try {
        const parsed = new URL(next, 'https://myapp.com');
        if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
            return res.redirect('/dashboard');
        }
        res.redirect(parsed.pathname + parsed.search);
    } catch (err) {
        res.redirect('/dashboard');
    }
});

module.exports = router;
