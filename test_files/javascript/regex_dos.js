// Test file: Regular Expression Denial of Service (ReDoS) — JavaScript
// Catastrophic backtracking: regex engine tries exponential combinations
// on crafted input — e.g. 'aaaaaaaaaaaaaaaaaaaaX' hangs the event loop.
// ESLint detect-unsafe-regex fires on some patterns but misses subtle ones.

const express = require('express');
const router = express.Router();

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: nested quantifiers cause exponential backtracking.
// Input 'aaaaaaaaaaaaaaaaaaaaX' (20 a's + X) takes seconds to reject.
const VULNERABLE_EMAIL_REGEX = /^([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z]{2,4})+$/;
const VULNERABLE_DATE_REGEX   = /^(\d{2}|\d{4})-?(0[1-9]|1[0-2])-?(0[1-9]|[12]\d|3[01])$/;

router.post('/validate_email_vulnerable', (req, res) => {
    // VULNERABLE: attacker sends a long malformed email string →
    // event loop blocks → entire Node.js server becomes unresponsive.
    const email = req.body.email;
    const valid = VULNERABLE_EMAIL_REGEX.test(email);
    res.json({ valid });
});

router.post('/validate_input_vulnerable', (req, res) => {
    const value = req.body.value || '';
    // VULNERABLE: (a+)+ style pattern — exponential on 'aaaaaaaaaaX'
    const unsafe = /^(a+)+$/.test(value);
    res.json({ match: unsafe });
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: linear-time email check using a non-backtracking approach
const SAFE_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

router.post('/validate_email_safe', (req, res) => {
    // SAFE: input length capped + non-catastrophic regex with no nested quantifiers.
    const email = (req.body.email || '').slice(0, 254);
    const valid = SAFE_EMAIL_REGEX.test(email);
    res.json({ valid });
});

module.exports = router;
