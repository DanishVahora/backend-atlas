const express = require('express');
const jwt = require('jsonwebtoken');
const users = require('../services/userService');
const limiter = require('../services/loginLimiter');

const router = express.Router();

// Exchange email + password for a 1-hour JWT.
router.post('/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'email and password are required' });
  if (await limiter.tooManyAttempts(email)) return res.status(429).json({ error: 'too many attempts' });
  const user = await users.verifyPassword(email, password);
  if (!user) {
    await limiter.recordFailure(email);
    return res.status(401).json({ error: 'invalid credentials' });
  }
  const token = jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });
  res.json({ token });
});

router.post('/register', async (req, res) => {
  const user = await users.create(req.body.email, req.body.password);
  res.status(201).json({ id: user.id });
});

module.exports = router;
