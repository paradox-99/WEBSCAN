// Test file: NoSQL Injection — JavaScript / MongoDB
// Attack: user sends {"username": {"$ne": null}, "password": {"$ne": null}}
// MongoDB treats this as a query operator — bypasses login entirely.
// ESLint has no rule for this. Requires semantic understanding of MongoDB API.

const express = require('express');
const router = express.Router();

// Mock db — replace with real mongoose/mongodb in production
const db = {
    users: {
        findOne: async (query) => {
            console.log('Query:', JSON.stringify(query));
            return null;
        }
    }
};

// ── VULNERABLE ────────────────────────────────────────────────────────────────
router.post('/login_vulnerable', async (req, res) => {
    // VULNERABLE: req.body is passed directly as a MongoDB query object.
    // Attacker body: {"username": {"$ne": null}, "password": {"$ne": null}}
    // MongoDB executes: find where username != null AND password != null → returns first user.
    const { username, password } = req.body;
    const user = await db.users.findOne({ username, password });
    if (user) return res.json({ success: true, user });
    res.status(401).json({ success: false });
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
router.post('/login_safe', async (req, res) => {
    // SAFE: coerce both fields to strings — MongoDB operators ($ne, $gt etc.)
    // are stripped because string coercion converts objects to "[object Object]".
    const username = String(req.body.username || '');
    const password = String(req.body.password || '');
    if (!username || !password) {
        return res.status(400).json({ error: 'Missing credentials' });
    }
    const user = await db.users.findOne({ username, password });
    if (user) return res.json({ success: true, user });
    res.status(401).json({ success: false });
});

module.exports = router;
