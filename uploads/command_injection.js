// Test file: Command Injection — JavaScript / Express
const express = require('express');
const { exec, execFile } = require('child_process');
const router = express.Router();

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: user-supplied host passed directly to exec() — allows shell injection
router.get('/ping_vulnerable', (req, res) => {
    const host = req.query.host;
    exec(`ping -c 1 ${host}`, (error, stdout, stderr) => {
        if (error) return res.status(500).json({ error: stderr });
        res.json({ output: stdout });
    });
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: uses execFile with argument list; no shell expansion possible
router.get('/ping_safe', (req, res) => {
    const host = req.query.host || '';
    if (!/^[a-zA-Z0-9.\-]+$/.test(host)) {
        return res.status(400).json({ error: 'Invalid hostname' });
    }
    execFile('ping', ['-c', '1', host], (error, stdout, stderr) => {
        if (error) return res.status(500).json({ error: stderr });
        res.json({ output: stdout });
    });
});

module.exports = router;
