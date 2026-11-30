const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();

const JWT_SECRET = "super-secret-signing-key-2026";

function verifyToken(token) {
  return jwt.decode(token, { verify_signature: false });
}

app.get('/session', (req, res) => {
  res.json(verifyToken(req.query.token));
});

module.exports = app;
