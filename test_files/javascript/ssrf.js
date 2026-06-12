// Test file: SSRF — JavaScript / Express
const express = require('express');
const axios = require('axios');
const router = express.Router();

const ALLOWED_HOSTS = ['api.trusted.com', 'data.example.com'];

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: fetches user-controlled URL directly — attacker can reach internal services
router.get('/fetch_vulnerable', async (req, res) => {
    const url = req.query.url;
    try {
        const response = await axios.get(url);
        res.json({ data: response.data });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: validates host against allowlist before making request
router.get('/fetch_safe', async (req, res) => {
    const url = req.query.url;
    let parsed;
    try {
        parsed = new URL(url);
    } catch (err) {
        return res.status(400).json({ error: 'Invalid URL' });
    }
    if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
        return res.status(403).json({ error: 'Host not allowed' });
    }
    const response = await axios.get(url);
    res.json({ data: response.data });
});

module.exports = router;
