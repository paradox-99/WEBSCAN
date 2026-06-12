// Test file: SQL Injection — JavaScript / Express
const express = require('express');
const mysql = require('mysql2');
const router = express.Router();

const db = mysql.createConnection({ host: 'localhost', user: 'app', database: 'mydb' });

// ── VULNERABLE ────────────────────────────────────────────────────────────────
// VULNERABLE: username is concatenated directly into the SQL string
router.get('/user_vulnerable', (req, res) => {
    const username = req.query.username;
    const query = "SELECT * FROM users WHERE username = '" + username + "'";
    db.query(query, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// ── SAFE ──────────────────────────────────────────────────────────────────────
// SAFE: parameterised query with placeholder prevents injection
router.get('/user_safe', (req, res) => {
    const username = req.query.username;
    const query = 'SELECT * FROM users WHERE username = ?';
    db.query(query, [username], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

module.exports = router;
